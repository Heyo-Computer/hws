//! The admin pages' top bar, rendered once, here.
//!
//! Every console page used to carry its own copy of the bar, and they drifted:
//! the dashboard folded its session controls into a tray, the plugin pages had
//! no tray and no menu button, the security and network pages still offered a
//! namespace user the fleet's Disks and Plugins until a `/whoami` came back,
//! and each sat in a container of a different width. A namespace user clicking
//! from the dashboard to Plugins and back saw the bar change shape and move.
//!
//! So the bar is a function of where the caller is, not of which page they are
//! on. Inside a namespace — `?namespace=`, or the one namespace a confined
//! caller has — every page shows the same links in the same order, each
//! carrying the namespace; the page only decides which one is current. Outside
//! one, it is the fleet's bar, with the fleet-only links left out for a caller
//! who could not open them.
//!
//! The bar is the first thing in `<body>`, full width, on every page that uses
//! it, so its position does not depend on the page's own layout either.

use crate::heyo_ui::escape;

/// Which page the bar is drawn on, so that link is marked current.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Page {
    Dashboard,
    Security,
    Network,
    /// A namespace's plugin console, or one plugin's dashboard inside it.
    NamespacePlugins,
}

/// Everything the bar depends on. The HTML fields are the page's own markup,
/// trusted; every other string is escaped here.
pub(crate) struct Bar<'a> {
    /// The app-lb's display name, shown beside "heyo" outside a namespace.
    pub app_name: &'a str,
    pub page: Page,
    /// The namespace the page is about, already validated.
    pub namespace: Option<&'a str>,
    /// Whether the caller reaches the fleet-wide pages (Releases, VM recovery,
    /// Disks, the fleet's Plugins). Without it those links are not drawn.
    pub fleet: bool,
    /// Whether this host offers namespaces any plugin, so a namespace's bar
    /// has a Plugins link worth following.
    pub namespace_plugins: bool,
    /// Who is signed in, for the tray. Escaped here.
    pub who: &'a str,
    /// The page's live status (a pill, an uptime): right of the nav, outside
    /// the tray. Trusted HTML.
    pub status_html: &'a str,
    /// Page controls that belong in the tray (Pause). Trusted HTML.
    pub tray_html: &'a str,
    /// The sign-out form when the session is a browser login. Trusted HTML.
    pub session_html: &'a str,
}

/// One nav link: label, href, which page it is, and the attributes the
/// dashboard's own script reads (`data-local-nav`, `data-fleet-only`, an id).
struct Link {
    label: &'static str,
    href: String,
    page: Option<Page>,
    attrs: &'static str,
}

fn ns_href(path: &str, ns: &str) -> String {
    let sep = if path.contains('?') { '&' } else { '?' };
    format!("{path}{sep}namespace={}", urlencode(ns))
}

/// Namespaces are `[A-Za-z0-9._-]`, but the bar does not lean on that.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn links(bar: &Bar) -> Vec<Link> {
    if let Some(ns) = bar.namespace {
        // One set, one order, on every page inside a namespace.
        let mut v = vec![
            Link {
                label: "Directory",
                href: ns_href("/", ns),
                page: None,
                attrs: "",
            },
            Link {
                label: "Dashboard",
                href: ns_href("/dashboard", ns),
                page: Some(Page::Dashboard),
                attrs: "",
            },
            Link {
                label: "Security",
                href: ns_href("/siem", ns),
                page: Some(Page::Security),
                attrs: "",
            },
            Link {
                label: "Network",
                href: ns_href("/network?view=local", ns),
                page: Some(Page::Network),
                attrs: r#" id="network-nav""#,
            },
            Link {
                label: "Metrics",
                href: ns_href("/metrics", ns),
                page: None,
                attrs: "",
            },
        ];
        if bar.namespace_plugins {
            v.push(Link {
                label: "Plugins",
                href: format!("/namespaces/{}/plugin-console", urlencode(ns)),
                page: Some(Page::NamespacePlugins),
                attrs: r#" id="plugins-nav""#,
            });
        }
        // The dashboard opens its "Get started" card for `onboarding=1`; on
        // the dashboard itself its script turns the click into that card.
        v.push(Link {
            label: "Get started",
            href: ns_href("/dashboard?onboarding=1", ns),
            page: None,
            attrs: r#" id="gs-open""#,
        });
        return v;
    }
    let mut v = vec![
        Link {
            label: "Directory",
            href: "/".into(),
            page: None,
            attrs: " data-local-nav",
        },
        Link {
            label: "Dashboard",
            href: "/dashboard".into(),
            page: Some(Page::Dashboard),
            attrs: "",
        },
    ];
    if bar.fleet {
        v.push(Link {
            label: "Releases",
            href: "/releases".into(),
            page: None,
            attrs: " data-fleet-only",
        });
        v.push(Link {
            label: "VM recovery",
            href: "/vm-recovery".into(),
            page: None,
            attrs: " data-fleet-only",
        });
    }
    v.push(Link {
        label: "Security",
        href: "/siem".into(),
        page: Some(Page::Security),
        attrs: " data-local-nav",
    });
    if bar.fleet {
        v.push(Link {
            label: "Disks",
            href: "/storage".into(),
            page: None,
            attrs: " data-local-nav data-fleet-only",
        });
        v.push(Link {
            label: "Plugins",
            href: "/plugins".into(),
            page: None,
            attrs: " data-local-nav data-fleet-only",
        });
    }
    v.push(Link {
        label: "Network",
        href: "/network".into(),
        page: Some(Page::Network),
        attrs: r#" id="network-nav""#,
    });
    v.push(Link {
        label: "Metrics",
        href: "/metrics".into(),
        page: None,
        attrs: " data-local-nav",
    });
    v
}

/// The bar, from `<header>` to `</header>`, with the script that works its
/// menu button and tray.
pub(crate) fn render(bar: &Bar) -> String {
    let (brand_href, brand_app) = match bar.namespace {
        Some(ns) => (ns_href("/dashboard", ns), format!("Namespace {ns}")),
        None => ("/".to_string(), bar.app_name.to_string()),
    };
    let mut nav = String::new();
    for l in links(bar) {
        let current = l.page == Some(bar.page);
        nav.push_str(&format!(
            "\n      <a href=\"{}\"{}{}>{}</a>",
            escape(&l.href),
            l.attrs,
            if current {
                r#" aria-current="page""#
            } else {
                ""
            },
            l.label,
        ));
    }
    format!(
        r##"<header class="topbar" id="topbar">
    <a class="topbar-brand" href="{brand_href}"><span>heyo</span><span class="topbar-app">{brand_app}</span></a>
    <button class="topbar-toggle" type="button" aria-expanded="false" aria-controls="topbar-nav" aria-label="Toggle navigation"><span class="bars"><span></span></span></button>
    <nav class="topbar-nav" id="topbar-nav">{nav}
    </nav>
    <div class="topbar-right">
      {status}
      <details class="topbar-tray" id="topbar-tray">
        <summary class="topbar-toggle tray-toggle" aria-label="More" title="More"><span aria-hidden="true">⋯</span></summary>
        <div class="tray-panel">
          <nav class="tray-nav" id="tray-nav" aria-label="More pages"></nav>
          <span class="topbar-user">{who}</span>
          {tray}
          <button class="theme-toggle" type="button" data-theme-toggle><span data-theme-label>theme</span></button>
          {session}
        </div>
      </details>
    </div>
  </header>
  <script>
  // The menu button (narrow screens) and the tray: open on click, close on a
  // link, a click elsewhere, or Escape.
  (function () {{
    var btn = document.querySelector("#topbar > .topbar-toggle");
    var nav = document.getElementById("topbar-nav");
    var tray = document.getElementById("topbar-tray");
    function close() {{ nav.classList.remove("open"); btn.setAttribute("aria-expanded", "false"); }}
    btn.addEventListener("click", function () {{
      btn.setAttribute("aria-expanded", String(nav.classList.toggle("open")));
    }});
    nav.addEventListener("click", function (e) {{ if (e.target.closest("a")) close(); }});
    document.addEventListener("click", function (e) {{
      if (!tray.contains(e.target) || e.target.closest("a")) tray.open = false;
    }});
    document.addEventListener("keydown", function (e) {{
      if (e.key === "Escape") {{ close(); tray.open = false; }}
    }});
  }})();
  </script>"##,
        brand_href = escape(&brand_href),
        brand_app = escape(&brand_app),
        status = bar.status_html,
        who = escape(bar.who),
        tray = bar.tray_html,
        session = bar.session_html,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bar(page: Page, namespace: Option<&'static str>, fleet: bool) -> Bar<'static> {
        Bar {
            app_name: "us5",
            page,
            namespace,
            fleet,
            namespace_plugins: true,
            who: "a@example.com",
            status_html: "",
            tray_html: "",
            session_html: "",
        }
    }

    fn nav_of(html: &str) -> Vec<(String, String)> {
        let start = html.find(r#"<nav class="topbar-nav""#).unwrap();
        let end = start + html[start..].find("</nav>").unwrap();
        html[start..end]
            .split("<a href=\"")
            .skip(1)
            .map(|a| {
                let href = a[..a.find('"').unwrap()].to_string();
                let label = a[a.find('>').unwrap() + 1..a.find("</a>").unwrap()].to_string();
                (label, href)
            })
            .collect()
    }

    /// The complaint this module exists for: inside a namespace, moving between
    /// pages must not change the bar. Only `aria-current` may differ.
    #[test]
    fn a_namespace_bar_is_the_same_on_every_page() {
        let pages = [
            Page::Dashboard,
            Page::Security,
            Page::Network,
            Page::NamespacePlugins,
        ];
        for fleet in [false, true] {
            let first = render(&bar(pages[0], Some("team-a"), fleet))
                .replace(r#" aria-current="page""#, "");
            for p in pages {
                let html = render(&bar(p, Some("team-a"), fleet));
                assert_eq!(
                    html.replace(r#" aria-current="page""#, ""),
                    first,
                    "{p:?} fleet={fleet}"
                );
                assert_eq!(html.matches(r#"aria-current="page""#).count(), 1, "{p:?}");
            }
        }
    }

    #[test]
    fn every_namespace_link_keeps_the_namespace() {
        let html = render(&bar(Page::Security, Some("team-a"), false));
        let nav = nav_of(&html);
        let labels: Vec<_> = nav.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(
            labels,
            [
                "Directory",
                "Dashboard",
                "Security",
                "Network",
                "Metrics",
                "Plugins",
                "Get started"
            ]
        );
        for (label, href) in &nav {
            assert!(
                href.contains("namespace=team-a") || href == "/namespaces/team-a/plugin-console",
                "{label}: {href}"
            );
        }
        assert!(html.contains(r#"href="/dashboard?namespace=team-a"><span>heyo</span><span class="topbar-app">Namespace team-a"#));
        // The fleet's pages are not offered inside a namespace, fleet or not.
        for fleet in [false, true] {
            let html = render(&bar(Page::Dashboard, Some("team-a"), fleet));
            assert!(
                !html.contains("\"/storage\"")
                    && !html.contains("\"/plugins\"")
                    && !html.contains("/releases")
            );
        }
    }

    #[test]
    fn plugins_is_left_out_where_the_host_offers_none() {
        let mut b = bar(Page::Dashboard, Some("team-a"), false);
        b.namespace_plugins = false;
        assert!(!render(&b).contains("plugin-console"));
    }

    #[test]
    fn the_fleet_bar_offers_fleet_pages_only_to_the_fleet() {
        let fleet: Vec<_> = nav_of(&render(&bar(Page::Network, None, true)))
            .into_iter()
            .map(|(l, _)| l)
            .collect();
        assert_eq!(
            fleet,
            [
                "Directory",
                "Dashboard",
                "Releases",
                "VM recovery",
                "Security",
                "Disks",
                "Plugins",
                "Network",
                "Metrics"
            ]
        );
        let confined: Vec<_> = nav_of(&render(&bar(Page::Network, None, false)))
            .into_iter()
            .map(|(l, _)| l)
            .collect();
        assert_eq!(
            confined,
            ["Directory", "Dashboard", "Security", "Network", "Metrics"]
        );
    }

    #[test]
    fn what_the_bar_did_not_write_is_escaped() {
        let mut b = bar(Page::Dashboard, None, true);
        b.app_name = "<x>";
        b.who = "\"><script>";
        let html = render(&b);
        assert!(!html.contains("<x>") && !html.contains("\"><script>"));
    }
}
