//! Image ownership is recorded by writers, never inferred from editable tags.
//! One selected image can have native copies on several controllers.
use crate::{config::DeploymentSpec, fleet_store::{Collection,Expect,FileCollection,FileOptions}};
use serde::{Deserialize,Serialize};
use std::{collections::{BTreeMap,BTreeSet},path::Path,sync::Arc};

#[derive(Clone,Debug,PartialEq,Eq,PartialOrd,Ord,Serialize,Deserialize)]
pub struct Owner { pub account_id:String,pub namespace:String,pub deployment:String }
impl Owner {
    fn of(spec:&DeploymentSpec)->Option<Self> {
        spec.account_id.as_ref().filter(|a|!a.is_empty()).map(|account_id|Self{
            account_id:account_id.clone(),namespace:spec.namespace.clone(),deployment:spec.id.clone()})
    }
}

#[derive(Clone,Debug,Default,Serialize,Deserialize)]
pub struct Copy {
    pub uncertain:bool,
    pub writers:u64,
    #[serde(default)]
    pub operations:BTreeMap<String,bool>,
    pub request:Option<serde_json::Value>,
    pub receipt:Option<serde_json::Value>,
    /// Why the daemon's last answer was not a receipt.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub error:Option<String>,
}

#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Publication {
    pub host:String,
    pub store:String,
    pub digest:String,
    pub owner:String,
    pub auth:Option<crate::secrets::SecretRef>,
    pub finished:bool,
    pub receipt:Option<serde_json::Value>,
    #[serde(default)]
    pub error:Option<String>,
}

#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Record {
    pub name:String,
    pub owners:BTreeSet<Owner>,
    pub copies:BTreeMap<String,Copy>,
    pub operation_id:Option<String>,
    #[serde(default)]
    pub immediate:bool,
    #[serde(default)]
    pub publications:BTreeMap<String,Publication>,
}
impl Record {
    /// Whether `host` still has something to do, or with `verify` anything to
    /// check again. Retained copies need nothing until their deadline.
    pub fn outstanding(&self,host:&str,now:u64,verify:bool)->bool {
        let due=|receipt:&serde_json::Value|receipt["purge_after"].as_u64().is_none_or(|t|now>=t);
        self.operation_id.is_some() && (self.publications.values().filter(|p|p.host==host).any(|p|
            verify || p.error.is_some() || match &p.receipt {
                Some(r) if r["status"]=="erased"=>false,
                Some(r) if r["status"]=="retained"=>due(r),
                _=>true,
            }) || self.copies.get(host).is_some_and(|c|
            verify || c.error.is_some() || match &c.receipt {
                Some(r) if r["state"]=="erased"=>false,
                Some(r) if r["state"]=="tombstoned"=>due(r),
                _=>true,
            }))
    }

    pub fn status(&self)->serde_json::Value {
        let complete=!self.copies.is_empty() && self.copies.values().all(|c|
            c.receipt.as_ref().is_some_and(|v|v["state"]=="erased"))
            && self.publications.values().all(|p|p.error.is_none() && p.receipt.as_ref().is_some_and(|r|r["status"]=="erased"));
        let admitted=!self.copies.is_empty() && self.copies.values().all(|c|
            c.receipt.as_ref().is_some_and(|v|v["state"]=="tombstoned" || v["state"]=="erased"))
            && self.publications.values().all(|p|p.error.is_none() && p.receipt.as_ref().is_some_and(|r|r["status"]=="retained" || r["status"]=="erased"));
        serde_json::json!({"image":self.name,"operation_id":self.operation_id,"immediate":self.immediate,
            "state":if self.operation_id.is_none(){"live"}else if complete{"erased"}else if admitted{"tombstoned"}else{"retaining"},
            "copies":self.copies.iter().map(|(host,c)|serde_json::json!({"host":host,"receipt":c.receipt,"error":c.error})).collect::<Vec<_>>(),
            "publications":self.publications.values().map(|p|serde_json::json!({"host":p.host,"store":p.store,"digest":p.digest,"receipt":p.receipt,"error":p.error})).collect::<Vec<_>>(),
            "scope":"recorded native image copies and image-created publications; externally supplied source artifacts are not owned"})
    }
}

#[derive(Debug)]
pub struct Store { local:FileCollection,shared:Option<Arc<crate::fleet_pg::PgStore>>,host:Option<String> }
impl Store {
    pub fn new(state:&Path)->Self {Self{local:FileCollection::new(state.with_extension("image-tombstones"),".json",
        FileOptions{private:true,..FileOptions::SYNCED}),shared:None,host:None}}
    pub fn with_host(mut self,host:&str)->Self {self.host=Some(host.into());self}
    pub fn with_shared(mut self,pg:Arc<crate::fleet_pg::PgStore>)->Self {self.shared=Some(pg);self}
    pub fn host(&self)->&str {self.host.as_deref().unwrap_or_else(||self.shared.as_ref().map(|pg|pg.host()).unwrap_or("local"))}
    fn read(&self,name:&str)->Result<Option<(Vec<u8>,u64)>,String> {
        if !crate::images::is_catalog_name(name){return Err("invalid image name".into());}
        match &self.shared {
            Some(pg)=>pg.get("image-tombstones",name).map_err(|e|e.to_string()),
            None=>self.local.get(name).map_err(|e|e.to_string()),
        }
    }
    pub fn get(&self,name:&str)->Result<Option<Record>,String> {
        self.read(name)?.map(|(bytes,_)|serde_json::from_slice(&bytes).map_err(|e|e.to_string())).transpose()
    }
    pub fn all(&self)->Result<Vec<Record>,String> {
        let bytes=match &self.shared {
            Some(pg)=>pg.list("image-tombstones").map_err(|e|e.to_string())?.into_iter().map(|(_,b,_)|b).collect(),
            None=>self.local.list().map_err(|e|e.to_string())?.into_iter().map(|e|e.body).collect::<Result<Vec<_>,_>>().map_err(|e|e.to_string())?,
        };
        bytes.into_iter().map(|b|serde_json::from_slice(&b).map_err(|e|e.to_string())).collect()
    }
    fn update(&self,name:&str,change:impl Fn(&mut Record)->Result<(),String>)->Result<Record,String> {
        for _ in 0..16 {
            let (mut record,expected)=match self.read(name)? {
                Some((bytes,revision))=>(serde_json::from_slice(&bytes).map_err(|e|e.to_string())?,Expect::Revision(revision)),
                None=>(Record{name:name.into(),owners:BTreeSet::new(),copies:BTreeMap::new(),operation_id:None,immediate:false,publications:BTreeMap::new()},Expect::Absent),
            };
            change(&mut record)?;
            let bytes=serde_json::to_vec(&record).map_err(|e|e.to_string())?;
            let result=match &self.shared {
                Some(pg)=>pg.put("image-tombstones",name,&bytes,expected,None).map(|_|()).map_err(|e|match e {
                    crate::fleet_pg::PgFailure::Store(crate::fleet_store::StoreError::Conflict{..})=>None,
                    other=>Some(other.to_string()),
                }),
                None=>self.local.put(name,&bytes,expected).map(|_|()).map_err(|e|match e {
                    crate::fleet_store::StoreError::Conflict{..}=>None,other=>Some(other.to_string()),
                }),
            };
            match result {Ok(())=>return Ok(record),Err(None)=>continue,Err(Some(error))=>return Err(error)}
        }
        Err("image authority write unresolved".into())
    }
    pub fn excluded(&self,name:&str)->bool {
        if !crate::images::is_catalog_name(name){return false;}
        !matches!(self.get(name),Ok(None)|Ok(Some(Record{operation_id:None,..})))
    }
    pub fn reference(&self,spec:&DeploymentSpec,name:&str)->Result<(),String> {
        // Unattributed consumers also protect the image; missing account
        // metadata is never permission to erase their source.
        let owner=Owner::of(spec).unwrap_or_else(||Owner{account_id:String::new(),namespace:spec.namespace.clone(),deployment:spec.id.clone()});
        self.update(name,|record|{
            if record.operation_id.is_some(){return Err("image is tombstoned".into());}
            record.owners.insert(owner.clone());Ok(())
        }).map(|_|())
    }
    pub fn reserve(&self,spec:&DeploymentSpec,name:&str,preexisting:bool)->Result<(),String> {
        let Some(owner)=Owner::of(spec) else {return Ok(());};
        self.update(name,|record|{
            if record.operation_id.is_some(){return Err("image is tombstoned".into());}
            record.owners.insert(owner.clone());
            let copy=record.copies.entry(self.host().into()).or_insert_with(||Copy{uncertain:preexisting,..Copy::default()});
            // An earlier unknown upload must not prevent a caller retrying its
            // build. It still counts as unresolved for destructive admission.
            copy.writers=copy.writers.checked_add(1).ok_or("image writer count overflow")?;
            Ok(())
        }).map(|_|())
    }
    pub fn finish(&self,spec:&DeploymentSpec,name:&str)->Result<(),String> {
        let Some(owner)=Owner::of(spec) else {return Ok(());};
        self.update(name,|record|{
            if !record.owners.contains(&owner){return Err("image writer ownership changed".into());}
            let copy=record.copies.get_mut(self.host()).ok_or("image writer missing")?;
            copy.writers=copy.writers.checked_sub(1).ok_or("image writer already completed")?;
            Ok(())
        }).map(|_|())
    }

    /// Stable operation identity includes the exact source digest and import
    /// options. Retrying it never increments an anonymous writer counter.
    pub fn reserve_operation(&self,spec:&DeploymentSpec,name:&str,operation:&str,preexisting:bool)->Result<(),String> {
        let Some(owner)=Owner::of(spec) else {return Ok(());};
        if operation.is_empty(){return Err("image writer operation missing".into());}
        self.update(name,|r|{
            if r.operation_id.is_some(){return Err("image is tombstoned".into());}
            r.owners.insert(owner.clone());
            let copy=r.copies.entry(self.host().into()).or_insert_with(||Copy{uncertain:preexisting,..Copy::default()});
            copy.operations.entry(operation.into()).or_insert(false);
            Ok(())
        }).map(|_|())
    }
    pub fn finish_operation(&self,spec:&DeploymentSpec,name:&str,operation:&str)->Result<(),String> {
        let Some(owner)=Owner::of(spec) else {return Ok(());};
        self.update(name,|r|{
            if !r.owners.contains(&owner){return Err("image writer owner changed".into());}
            let done=r.copies.get_mut(self.host()).and_then(|c|c.operations.get_mut(operation)).ok_or("image writer operation missing")?;
            *done=true;Ok(())
        }).map(|_|())
    }

    pub fn reserve_publication(&self,spec:&DeploymentSpec,name:&str,store:&str,digest:&str,auth:Option<crate::secrets::SecretRef>)->Result<Publication,String> {
        use sha2::{Digest as _,Sha256};
        let owner=Owner::of(spec).ok_or("image publication requires account ownership")?;
        if !crate::store_gateway::is_digest(digest){return Err("invalid image publication digest".into());}
        let token=Self::owner_token(&owner,name);
        let key=format!("{:x}",Sha256::digest(serde_json::to_vec(&(self.host(),store.trim_end_matches('/'),digest)).map_err(|e|e.to_string())?));
        let publication=Publication{host:self.host().into(),store:store.trim_end_matches('/').into(),digest:digest.into(),owner:token,auth,finished:false,receipt:None,error:None};
        let record=self.update(name,|r|{
            if r.operation_id.is_some(){return Err("image is tombstoned".into());}
            r.owners.insert(owner.clone());
            if let Some(old)=r.publications.get(&key) {
                if old.owner!=publication.owner || old.auth!=publication.auth {return Err("image publication operation changed".into());}
            } else {r.publications.insert(key.clone(),publication.clone());}
            Ok(())
        })?;
        Ok(record.publications[&key].clone())
    }
    pub fn finish_publication(&self,name:&str,publication:&Publication)->Result<(),String> {
        self.update(name,|r|{
            let p=r.publications.values_mut().find(|p|p.host==self.host() && p.store==publication.store && p.digest==publication.digest && p.owner==publication.owner).ok_or("image publication reservation missing")?;
            p.finished=true;Ok(())
        }).map(|_|())
    }
    /// Import only historical creation evidence, never a pull/reference record.
    pub fn enroll_legacy_publications(&self,spec:&DeploymentSpec,name:&str,registry:&crate::registry::Registry)->Result<(),String> {
        let Some(identity)=crate::company_deletion::Store::identity(spec) else {return Ok(());};
        let resources=registry.company_deletions.resources(&identity)?;
        let owner=Owner::of(spec).ok_or("image creator missing")?;
        let mut publications=Vec::new();
        for r in resources.values().filter(|r|r.deployment==spec.id && !r.erased && r.locations.iter().any(|s|s==name)
            && matches!(r.kind.as_str(),"build_owned"|"image_publication")) {
            if !r.writer_finished || !r.shared_with.is_empty(){return Err("historical image publication writer/ownership is unresolved".into());}
            for a in &r.artifacts {
                if resources.values().any(|other|!other.erased && !other.locations.iter().any(|s|s==name)
                    && other.artifacts.iter().any(|b|b.store==a.store && b.digest==a.digest)) {
                    return Err("historical image publication is shared with another resource".into());
                }
                publications.push(Publication{host:r.host.clone(),store:a.store.clone(),digest:a.digest.clone(),
                    owner:crate::company_deletion::Store::key(&identity),auth:None,finished:true,receipt:None,error:None});
            }
        }
        if publications.is_empty(){return Ok(());}
        self.update(name,|r|{
            if !r.owners.contains(&owner){return Err("historical image publication owner mismatch".into());}
            for p in &publications {
                if r.publications.values().any(|old|old.host==p.host && old.store==p.store && old.digest==p.digest){continue;}
                if r.operation_id.is_some(){return Err("image publication inventory changed after admission".into());}
                use sha2::{Digest as _,Sha256};
                let key=format!("{:x}",Sha256::digest(serde_json::to_vec(&(&p.host,&p.store,&p.digest)).map_err(|e|e.to_string())?));
                r.publications.insert(key,p.clone());
            }
            Ok(())
        }).map(|_|())
    }
    pub fn publication_owner(&self,spec:&DeploymentSpec,name:&str)->Result<Option<String>,String> {
        let Some(owner)=Owner::of(spec) else {return Ok(None);};
        Ok(self.get(name)?.filter(|r|r.owners.contains(&owner)).and_then(|r|
            r.publications.values().find(|p|p.owner==Self::owner_token(&owner,name)).map(|p|p.owner.clone())))
    }
    fn owner_token(owner:&Owner,name:&str)->String {
        use sha2::{Digest as _,Sha256};
        format!("{:x}",Sha256::digest(serde_json::to_vec(&("image-resource-v1",owner,name)).expect("image owner serializes")))
    }
    pub fn copy_error(&self,name:&str,error:&str)->Result<(),String> {
        self.update(name,|r|{
            r.copies.get_mut(self.host()).ok_or("image copy missing")?.error=Some(error.into());Ok(())
        }).map(|_|())
    }
    pub fn publication_error(&self,name:&str,publication:&Publication,error:&str)->Result<(),String> {
        self.update(name,|r|{
            let p=r.publications.values_mut().find(|p|p.host==self.host() && p.store==publication.store && p.digest==publication.digest && p.owner==publication.owner).ok_or("image publication reservation missing")?;
            p.error=Some(error.into());Ok(())
        }).map(|_|())
    }
    pub fn publication_receipt(&self,name:&str,publication:&Publication,receipt:serde_json::Value)->Result<(),String> {
        self.update(name,|r|{
            if r.operation_id.is_none(){return Err("image deletion not admitted".into());}
            let p=r.publications.values_mut().find(|p|p.host==self.host() && p.store==publication.store && p.digest==publication.digest && p.owner==publication.owner).ok_or("image publication reservation missing")?;
            let requested=receipt["requested_at"].as_u64().ok_or("publication admission time missing")?;
            if receipt["owner"]!=p.owner || receipt["digest"]!=p.digest || receipt["revoked"]!=true || receipt["exclusive"]!=true
                || !receipt["pending"].as_array().is_some_and(Vec::is_empty)
                || !receipt["purge_after"].as_u64().is_some_and(|t|t>=requested.saturating_add(if r.immediate {0}else{604800}))
                || receipt["immediate"].as_bool().unwrap_or(false)!=r.immediate
                || !matches!(receipt["status"].as_str(),Some("retained"|"erased")) {
                return Err("image publication revocation/retention acknowledgement mismatch".into());
            }
            if receipt["status"]=="erased" {
                let caches=receipt["caches"].as_array().ok_or("publication cache inventory missing")?;
                let cleared=receipt["cleared_caches"].as_array().ok_or("publication cache acknowledgement missing")?;
                if !caches.iter().all(|c|cleared.contains(c)) || !receipt["conflicted_caches"].as_array().is_some_and(Vec::is_empty) {
                    return Err("image publication cache purge unconfirmed".into());
                }
            }
            if p.receipt.as_ref().is_some_and(|old|old["requested_at"]!=receipt["requested_at"] || old["purge_after"]!=receipt["purge_after"]) {
                return Err("image publication admission changed".into());
            }
            p.finished=true;p.error=None;p.receipt=Some(receipt.clone());Ok(())
        }).map(|_|())
    }
    pub fn owned(&self,spec:&DeploymentSpec,name:&str)->Result<Record,String> {
        let owner=Owner::of(spec).ok_or("image account owner missing")?;
        let record=self.get(name)?.ok_or("image has no recorded creator")?;
        if record.owners!=BTreeSet::from([owner]) || record.copies.is_empty()
            || record.copies.values().any(|c|c.uncertain) {
            return Err("image is shared or predates ownership tracking".into());
        }
        Ok(record)
    }
    pub fn begin(&self,spec:&DeploymentSpec,name:&str,operation:&str,immediate:bool)->Result<Record,String> {
        self.owned(spec,name)?;
        if operation.is_empty() || operation.len()>128 || !operation.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_".contains(&b)) {
            return Err("invalid operation ID".into());
        }
        let owner=Owner::of(spec).unwrap();
        self.update(name,|record|{
            if record.owners!=BTreeSet::from([owner.clone()]) || record.copies.values().any(|c|c.uncertain) {
                return Err("image ownership changed".into());
            }
            if record.operation_id.as_deref().is_some_and(|id|id!=operation || record.immediate!=immediate){return Err("image tombstone operation changed".into());}
            record.operation_id=Some(operation.into());record.immediate=immediate;Ok(())
        })
    }
    pub fn native_request(&self,name:&str,request:serde_json::Value)->Result<(),String> {
        self.update(name,|record|{
            if request["operation_id"].as_str()!=record.operation_id.as_deref() || request["target"]["name"]!=name
                || request["immediate"].as_bool().unwrap_or(false)!=record.immediate {
                return Err("native image request identity mismatch".into());
            }
            let copy=record.copies.get_mut(self.host()).ok_or("image copy owner missing")?;
            if copy.request.as_ref().is_some_and(|old|old!=&request){return Err("native image incarnation changed".into());}
            copy.request=Some(request.clone());Ok(())
        }).map(|_|())
    }
    pub fn receipt(&self,name:&str,receipt:serde_json::Value)->Result<(),String> {
        self.update(name,|record|{
            let copy=record.copies.get_mut(self.host()).ok_or("image copy missing")?;
            let requested=receipt["requested_at"].as_u64().ok_or("native admission time missing")?;
            if copy.request.as_ref()!=Some(&receipt["request"])
                || requested.checked_add(if record.immediate {0}else{604800})!=receipt["purge_after"].as_u64()
                || !matches!(receipt["state"].as_str(),Some("retaining"|"tombstoned"|"erased"))
                || (receipt["state"]=="erased" && !receipt["erased_at"].as_u64().is_some_and(|t|t>=requested.saturating_add(if record.immediate {0}else{604800}))) {
                return Err("native image receipt identity or retention mismatch".into());
            }
            // Only the native admission receipt proves that prior imports
            // have drained and future imports are fenced. No elapsed-time
            // heuristic or missing HTTP response clears a writer operation.
            if receipt["state"]=="tombstoned" || receipt["state"]=="erased" {
                for done in copy.operations.values_mut(){*done=true;}
                // Older journals used anonymous counters. The same exact
                // native fence drains those writers, without claiming that
                // any individual abandoned upload completed successfully.
                copy.writers=0;
            }
            copy.error=None;copy.receipt=Some(receipt.clone());Ok(())
        }).map(|_|())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn spec()->DeploymentSpec {
        serde_json::from_value(serde_json::json!({"id":"web","account_id":"account","namespace":"team",
            "routes":[],"vm":{"driver":"kvm","port":8080}})).unwrap()
    }
    fn acknowledge(store:&Store,name:&str,state:&str) {
        let request=serde_json::json!({"operation_id":"delete-1","target":{"name":name,"host":store.host()}});
        store.native_request(name,request.clone()).unwrap();
        store.receipt(name,serde_json::json!({"request":request,"requested_at":10,"purge_after":604810,
            "state":state,"erased_at":if state=="erased"{Some(604810u64)}else{None}})).unwrap();
    }
    #[test]
    fn immediate_image_deletion_requires_matching_native_policy() {
        let root=tempfile::tempdir().unwrap();
        let store=Store::new(&root.path().join("state"));let spec=spec();
        store.reserve(&spec,"owned",false).unwrap();
        store.finish(&spec,"owned").unwrap();
        store.begin(&spec,"owned","delete-now",true).unwrap();
        assert!(store.begin(&spec,"owned","delete-now",false).is_err());
        let request=serde_json::json!({"operation_id":"delete-now","immediate":true,
            "target":{"name":"owned","host":"local"}});
        store.native_request("owned",request.clone()).unwrap();
        let mut receipt=serde_json::json!({"request":request,"requested_at":10,"purge_after":604810,
            "state":"erased","erased_at":604810});
        assert!(store.receipt("owned",receipt.clone()).is_err());
        receipt["purge_after"]=10.into();receipt["erased_at"]=10.into();
        store.receipt("owned",receipt).unwrap();
        assert_eq!(store.get("owned").unwrap().unwrap().status()["state"],"erased");
    }
    #[test]
    fn exact_writer_retry_survives_restart_and_only_native_fencing_drains_unknown_outcomes() {
        let root=tempfile::tempdir().unwrap();let path=root.path().join("state");
        let store=Store::new(&path);let spec=spec();
        store.reserve_operation(&spec,"owned","import-digest-grow-0",false).unwrap();
        let restarted=Store::new(&path);
        restarted.reserve_operation(&spec,"owned","import-digest-grow-0",true).unwrap();
        let copy=restarted.get("owned").unwrap().unwrap().copies["local"].clone();
        assert_eq!(copy.operations.len(),1);assert_eq!(copy.writers,0);assert!(!copy.uncertain);
        assert!(!copy.operations["import-digest-grow-0"]);
        // Admission may fence a crashed writer, but it is not itself a drain receipt.
        restarted.begin(&spec,"owned","delete-1",false).unwrap();
        assert_eq!(restarted.get("owned").unwrap().unwrap().status()["state"],"retaining");
        assert!(restarted.reserve_operation(&spec,"owned","import-digest-grow-0",true).is_err());
        acknowledge(&restarted,"owned","tombstoned");
        assert!(restarted.get("owned").unwrap().unwrap().copies["local"].operations["import-digest-grow-0"]);
        restarted.finish_operation(&spec,"owned","import-digest-grow-0").unwrap();
        restarted.finish_operation(&spec,"owned","import-digest-grow-0").unwrap();
        assert!(restarted.finish_operation(&spec,"owned","other-operation").is_err());
        restarted.reserve(&spec,"legacy-writer",false).unwrap();
        restarted.begin(&spec,"legacy-writer","delete-1",false).unwrap();
        assert_eq!(restarted.get("legacy-writer").unwrap().unwrap().copies["local"].writers,1);
        acknowledge(&restarted,"legacy-writer","retaining");
        assert_eq!(restarted.get("legacy-writer").unwrap().unwrap().copies["local"].writers,1);
        acknowledge(&restarted,"legacy-writer","tombstoned");
        assert_eq!(restarted.get("legacy-writer").unwrap().unwrap().copies["local"].writers,0);
    }
    #[test]
    fn owned_publications_gate_image_receipts_and_do_not_adopt_external_sources() {
        let root=tempfile::tempdir().unwrap();let path=root.path().join("state");
        let store=Store::new(&path);let spec=spec();
        store.reserve_operation(&spec,"owned","build-digest",false).unwrap();
        store.finish_operation(&spec,"owned","build-digest").unwrap();
        let digest="a".repeat(64);
        let p=store.reserve_publication(&spec,"owned","https://store.example",&digest,None).unwrap();
        assert_eq!(store.reserve_publication(&spec,"owned","https://store.example/",&digest,None).unwrap().owner,p.owner);
        store.begin(&spec,"owned","delete-1",false).unwrap();
        acknowledge(&store,"owned","erased");
        assert_eq!(store.get("owned").unwrap().unwrap().status()["state"],"retaining");
        let receipt=serde_json::json!({"owner":p.owner,"digest":digest,"status":"retained","revoked":true,
            "exclusive":true,"pending":[],"requested_at":10,"purge_after":604810,
            "caches":["region-a","region-b"],"cleared_caches":[],"conflicted_caches":[]});
        let mut shared=receipt.clone();shared["exclusive"]=false.into();
        assert!(store.publication_receipt("owned",&p,shared).is_err());
        store.publication_receipt("owned",&p,receipt.clone()).unwrap();
        assert_eq!(store.get("owned").unwrap().unwrap().status()["state"],"tombstoned");
        let mut erased=receipt;erased["status"]="erased".into();
        assert!(store.publication_receipt("owned",&p,erased.clone()).is_err());
        erased["cleared_caches"]=serde_json::json!(["region-a","region-b"]);
        store.publication_receipt("owned",&p,erased).unwrap();
        assert_eq!(Store::new(&path).get("owned").unwrap().unwrap().status()["state"],"erased");
        store.publication_error("owned",&p,"remote erasure verification failed").unwrap();
        assert_eq!(Store::new(&path).get("owned").unwrap().unwrap().status()["state"],"retaining");
        store.reserve_operation(&spec,"external-source","import-external",false).unwrap();
        store.finish_operation(&spec,"external-source","import-external").unwrap();
        assert!(store.get("external-source").unwrap().unwrap().publications.is_empty(),"importing an external source never adopts its artifact");
        let mut other=spec.clone();other.id="other-deployment".into();
        store.reference(&other,"external-source").unwrap();
        assert!(store.begin(&spec,"external-source","delete-1",false).is_err());
    }
    #[test]
    fn legacy_creator_evidence_is_imported_but_pull_sources_are_not() {
        let root=tempfile::tempdir().unwrap();
        let registry=crate::registry::Registry::new(root.path().join("registry.json"));
        let store=&registry.image_tombstones;
        let mut spec=spec();
        spec.vm.as_mut().unwrap().company_policy=Some(crate::config::CompanyPolicy{
            company:"old-company".into(),role:"web".into(),ingress:vec![]});
        for (name,kind,digest) in [("built","build_owned","a".repeat(64)),("pulled","pull_owned","b".repeat(64))] {
            store.reserve_operation(&spec,name,"native-import",false).unwrap();
            store.finish_operation(&spec,name,"native-import").unwrap();
            let reservation=registry.company_deletions.reserve(&spec,kind,"local",vec![name.into()]).unwrap().unwrap();
            registry.company_deletions.finish_artifact(&reservation,"https://store.example",&digest).unwrap();
            registry.company_deletions.finish(&reservation,&[]).unwrap();
            store.enroll_legacy_publications(&spec,name,&registry).unwrap();
        }
        assert_eq!(store.get("built").unwrap().unwrap().publications.len(),1);
        assert!(store.get("pulled").unwrap().unwrap().publications.is_empty());
    }
    #[test]
    fn ownership_is_independent_of_tags_and_retention_receipts_are_exact() {
        let root=tempfile::tempdir().unwrap();let path=root.path().join("state");
        let store=Store::new(&path);let spec=spec();
        store.reserve(&spec,"owned",false).unwrap();
        assert_eq!(store.get("owned").unwrap().unwrap().copies["local"].writers,1);
        store.finish(&spec,"owned").unwrap();
        store.begin(&spec,"owned","delete-1",false).unwrap();
        acknowledge(&store,"owned","tombstoned");
        assert_eq!(store.get("owned").unwrap().unwrap().status()["state"],"tombstoned");
        assert!(store.reserve(&spec,"owned",true).is_err());
        assert!(store.begin(&spec,"owned","changed",false).is_err());
        acknowledge(&store,"owned","erased");
        let restarted=Store::new(&path);
        assert!(restarted.excluded("owned"));
        assert_eq!(restarted.get("owned").unwrap().unwrap().status()["state"],"erased");
        store.reserve(&spec,"preexisting",true).unwrap();store.finish(&spec,"preexisting").unwrap();
        assert!(store.begin(&spec,"preexisting","delete-1",false).is_err());
        store.reserve(&spec,"shared",false).unwrap();store.finish(&spec,"shared").unwrap();
        let mut other=spec.clone();other.account_id=Some("other-account".into());
        store.reserve(&other,"shared",true).unwrap();store.finish(&other,"shared").unwrap();
        assert!(store.begin(&spec,"shared","delete-1",false).is_err());
    }
    #[test]
    fn a_copy_is_outstanding_until_confirmed_and_again_when_its_retention_ends() {
        let root=tempfile::tempdir().unwrap();let store=Store::new(&root.path().join("state.json"));let spec=spec();
        store.reserve(&spec,"owned",false).unwrap();store.finish(&spec,"owned").unwrap();
        let outstanding=|now,verify|store.get("owned").unwrap().unwrap().outstanding(store.host(),now,verify);
        assert!(!outstanding(0,true),"nothing was asked to be deleted");
        store.begin(&spec,"owned","delete-1",false).unwrap();
        assert!(outstanding(0,false));
        assert!(!store.get("owned").unwrap().unwrap().outstanding("another-host",0,true),"each host answers for its own copy");
        acknowledge(&store,"owned","tombstoned");
        let due=store.get("owned").unwrap().unwrap().copies[store.host()].receipt.as_ref().unwrap()["purge_after"].as_u64().unwrap();
        assert!(!outstanding(due-1,false));
        assert!(outstanding(due,false));
        acknowledge(&store,"owned","erased");
        assert!(!outstanding(u64::MAX,false));
        assert!(outstanding(0,true),"finished copies are still checked now and then");
        store.copy_error("owned","unreachable").unwrap();
        assert!(outstanding(0,false));
        assert_eq!(store.get("owned").unwrap().unwrap().status()["copies"][0]["error"],"unreachable");
    }

    #[test]
    #[ignore="requires disposable APP_LB_FLEET_TEST_DATABASE_URL"]
    fn shared_image_completion_waits_for_every_copy() {
        let pg=crate::fleet_pg::tests::test_store("image_tombstone","host-a/100").unwrap();
        let peer=crate::fleet_pg::tests::peer(&pg,"host-b/200");
        let root=tempfile::tempdir().unwrap();
        let registry=|name:&str,host:&str,pg|crate::registry::Registry::new(root.path().join(name).with_extension("json"))
            .with_fleet(Arc::new(FileCollection::new(root.path().join(name),".json",FileOptions::SYNCED)),host)
            .with_company_deletion_store(pg);
        let a=registry("a","host-a",pg.clone()).image_tombstones;
        let b=registry("b","host-b",peer).image_tombstones;
        let spec=spec();
        a.reserve(&spec,"image",false).unwrap();a.finish(&spec,"image").unwrap();
        b.reserve(&spec,"image",false).unwrap();b.finish(&spec,"image").unwrap();
        let a=registry("restarted","host-a",crate::fleet_pg::tests::peer(&pg,"host-a/300")).image_tombstones;
        assert_eq!(a.get("image").unwrap().unwrap().copies.keys().cloned().collect::<BTreeSet<_>>(),
            BTreeSet::from(["host-a".into(),"host-b".into()]));
        a.begin(&spec,"image","delete-1",false).unwrap();
        assert!(b.excluded("image"));
        acknowledge(&a,"image","erased");
        assert_eq!(b.get("image").unwrap().unwrap().status()["state"],"retaining");
        acknowledge(&b,"image","tombstoned");
        assert_eq!(a.get("image").unwrap().unwrap().status()["state"],"tombstoned");
        acknowledge(&b,"image","erased");
        assert_eq!(a.get("image").unwrap().unwrap().status()["state"],"erased");
    }
}
