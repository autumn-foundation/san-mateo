//! The `OpenAPI` document matches the router.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::literal_string_with_formatting_args
)]

use std::collections::BTreeSet;

use serde_json::Value;

const SPEC: &str = include_str!("../openapi.yaml");

fn spec() -> Value {
    serde_norway::from_str(SPEC).expect("openapi.yaml parses")
}

fn methods(spec_method: &str) -> Vec<String> {
    if spec_method == "ANY" {
        ["get", "post", "put", "patch", "delete"]
            .map(str::to_owned)
            .to_vec()
    } else {
        vec![spec_method.to_ascii_lowercase()]
    }
}

#[test]
fn the_document_is_openapi_3_1_with_the_crate_version() {
    let s = spec();
    assert_eq!(s["openapi"], "3.1.0");
    assert_eq!(s["info"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(s["components"]["securitySchemes"]["bearerAuth"].is_object());
}

/// The routes with their own path in the document. The root route of a proxy
/// (`/proxy/`) is `/proxy/{path}` with an empty path, so the document has
/// one path for both.
fn documented_routes() -> impl Iterator<Item = &'static san_mateo::api::RouteSpec> {
    san_mateo::api::ROUTES
        .iter()
        .filter(|r| !r.path.ends_with('/'))
}

#[test]
fn each_proxy_route_has_a_root_route_with_the_same_scope() {
    let routes = san_mateo::api::ROUTES;
    let mut roots: Vec<_> = routes.iter().filter(|r| r.path.ends_with('/')).collect();
    for r in routes {
        let Some(root) = r.path.strip_suffix("{*path}") else {
            continue;
        };
        let at = roots
            .iter()
            .position(|x| x.path == root)
            .unwrap_or_else(|| panic!("{} has no route for {root}", r.path));
        let x = roots.remove(at);
        assert_eq!((x.method, x.scope), (r.method, r.scope), "{root}");
    }
    assert!(roots.is_empty(), "no path route for {roots:?}");
}

#[test]
fn each_route_is_in_the_document_and_no_other_path_is() {
    let s = spec();
    let paths = s["paths"].as_object().expect("paths");
    let mut want = BTreeSet::new();
    for r in documented_routes() {
        for m in methods(r.method) {
            want.insert((r.path.replace("{*path}", "{path}"), m));
        }
    }
    let mut have = BTreeSet::new();
    for (path, item) in paths {
        for m in ["get", "post", "put", "patch", "delete"] {
            if item.get(m).is_some() {
                have.insert((path.clone(), m.to_owned()));
            }
        }
    }
    let missing: Vec<_> = want.difference(&have).collect();
    let extra: Vec<_> = have.difference(&want).collect();
    assert!(missing.is_empty(), "missing in openapi.yaml: {missing:?}");
    assert!(extra.is_empty(), "not in the router: {extra:?}");
}

#[test]
fn the_security_of_each_operation_matches_the_route_list() {
    let s = spec();
    let global = s["security"].clone();
    for r in documented_routes() {
        let path = r.path.replace("{*path}", "{path}");
        for m in methods(r.method) {
            let op = &s["paths"][&path][&m];
            let security = op.get("security").unwrap_or(&global);
            let needs_key = security
                .as_array()
                .is_some_and(|a| a.iter().any(|req| req.get("bearerAuth").is_some()));
            assert_eq!(needs_key, r.secret_key, "{m} {path}");
            assert!(op["operationId"].is_string(), "{m} {path}: operationId");
            assert_eq!(
                op.get("x-scope").and_then(Value::as_str),
                r.scope,
                "{m} {path}: x-scope is the scope of the route"
            );
        }
    }
}

#[test]
fn each_path_parameter_is_declared() {
    let s = spec();
    for (path, item) in s["paths"].as_object().expect("paths") {
        let names: BTreeSet<String> = path
            .split('/')
            .filter_map(|seg| seg.strip_prefix('{')?.strip_suffix('}'))
            .map(str::to_owned)
            .collect();
        for (m, op) in item.as_object().expect("item") {
            if m == "parameters" {
                continue;
            }
            let declared: BTreeSet<String> = op["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(item["parameters"].as_array().into_iter().flatten())
                .filter_map(|p| {
                    let p = resolve(&s, p);
                    (p["in"] == "path").then(|| p["name"].as_str().unwrap_or_default().to_owned())
                })
                .collect();
            assert_eq!(declared, names, "{m} {path}");
        }
    }
}

fn resolve<'a>(s: &'a Value, p: &'a Value) -> &'a Value {
    p["$ref"].as_str().map_or(p, |r| {
        r.trim_start_matches("#/").split('/').fold(s, |v, k| &v[k])
    })
}

fn refs<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::Object(m) => {
            if let Some(Value::String(r)) = m.get("$ref") {
                out.push(r);
            }
            m.values().for_each(|x| refs(x, out));
        }
        Value::Array(a) => a.iter().for_each(|x| refs(x, out)),
        _ => {}
    }
}

#[test]
fn each_reference_resolves_to_a_component() {
    let s = spec();
    let mut all = Vec::new();
    refs(&s, &mut all);
    assert!(all.len() > 50);
    for r in all {
        assert!(r.starts_with("#/components/"), "{r}");
        let target = r.trim_start_matches("#/").split('/').fold(&s, |v, k| &v[k]);
        assert!(target.is_object(), "{r} does not resolve");
    }
}

#[test]
fn operation_ids_are_unique() {
    let s = spec();
    let mut seen = BTreeSet::new();
    for item in s["paths"].as_object().expect("paths").values() {
        for (m, op) in item.as_object().expect("item") {
            if m == "parameters" {
                continue;
            }
            let id = op["operationId"].as_str().expect("operationId");
            assert!(seen.insert(id.to_owned()), "duplicate {id}");
        }
    }
}
