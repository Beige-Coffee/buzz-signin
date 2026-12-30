//! SCIM 2.0 (RFC 7643 and RFC 7644), read and written: what of a directory's
//! request matters here, and nothing else. No database and no network. The
//! error texts are fixed: none repeats what was sent, which can hold a
//! person's phone number or a password.

use crate::directory::Person;
use serde_json::{json, Map, Value};

pub const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
/// The most people on one page of a list.
pub const MOST: i64 = 1000;
/// The most bytes of a user name or an `externalId`.
const LONGEST: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScimError {
    pub status: u16,
    pub scim_type: Option<&'static str>,
    pub detail: &'static str,
}

impl ScimError {
    pub const fn new(status: u16, scim_type: Option<&'static str>, detail: &'static str) -> ScimError {
        ScimError { status, scim_type, detail }
    }
    const fn value(detail: &'static str) -> ScimError {
        ScimError::new(400, Some("invalidValue"), detail)
    }
    pub const fn no_user_name() -> ScimError {
        ScimError::value("userName is required")
    }
    pub const fn syntax() -> ScimError {
        ScimError::new(400, Some("invalidSyntax"), "the request is not a SCIM message this server can read")
    }
    pub fn body(&self) -> Value {
        let mut v = json!({ "schemas": [ERROR], "status": self.status.to_string(), "detail": self.detail });
        if let Some(t) = self.scim_type {
            v["scimType"] = json!(t);
        }
        v
    }
}

type Parsed<T> = Result<T, ScimError>;

/// What a whole person, as sent with POST or PUT, says. Nothing for what the
/// request leaves out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    pub user_name: Option<String>,
    /// `Some(None)`: sent, and empty.
    pub external_id: Option<Option<String>>,
    pub active: Option<bool>,
}

/// One change to a listed person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    UserName(String),
    ExternalId(Option<String>),
    Active(bool),
}

impl Edit {
    pub fn apply(&self, p: &mut Person) {
        match self {
            Edit::UserName(s) => p.user_name = s.clone(),
            Edit::ExternalId(s) => p.external_id = s.clone(),
            Edit::Active(b) => p.active = *b,
        }
    }
}

impl Wanted {
    /// The person after a PUT. What it leaves out stays: Okta's documentation
    /// has a PUT without `externalId`, and that is no leave.
    pub fn over(&self, p: &Person) -> Person {
        Person {
            user_name: self.user_name.clone().unwrap_or_else(|| p.user_name.clone()),
            external_id: self.external_id.clone().unwrap_or_else(|| p.external_id.clone()),
            active: self.active.unwrap_or(p.active),
            ..p.clone()
        }
    }
}

/// An attribute this server keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attr {
    UserName,
    ExternalId,
    Active,
}

/// An attribute's name without the core schema's prefix. SCIM compares names
/// without regard to case.
fn short(name: &str) -> &str {
    let name = name.trim();
    match name.get(..USER.len()) {
        Some(p) if p.eq_ignore_ascii_case(USER) => name[USER.len()..].strip_prefix(':').unwrap_or(&name[USER.len()..]),
        _ => name,
    }
}

fn attr(name: &str) -> Option<Attr> {
    match short(name).to_ascii_lowercase().as_str() {
        "username" => Some(Attr::UserName),
        "externalid" => Some(Attr::ExternalId),
        "active" => Some(Attr::Active),
        _ => None,
    }
}

/// Entra writes a single value as `[{"value": ...}]` at times.
fn single(v: &Value) -> &Value {
    match v {
        Value::Array(a) if a.len() == 1 => a[0].get("value").unwrap_or(&a[0]),
        v => v,
    }
}

fn text(v: &Value) -> Parsed<Option<String>> {
    let s = match single(v) {
        Value::Null => return Ok(None),
        Value::String(s) => s.clone(),
        Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
        _ => return Err(ScimError::value("userName and externalId must be text")),
    };
    if s.trim().is_empty() {
        return Ok(None);
    }
    if s.len() > LONGEST || s.chars().any(char::is_control) {
        return Err(ScimError::value("userName and externalId must be at most 1024 bytes, with no control characters"));
    }
    Ok(Some(s))
}

/// Entra sends `"False"` as text unless its tenant URL asks it not to.
fn truth(v: &Value) -> Parsed<bool> {
    match single(v) {
        Value::Bool(b) => Ok(*b),
        Value::String(s) if s.trim().eq_ignore_ascii_case("true") => Ok(true),
        Value::String(s) if s.trim().eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(ScimError::value("active must be true or false")),
    }
}

fn edit(a: Attr, v: &Value) -> Parsed<Edit> {
    Ok(match a {
        Attr::UserName => Edit::UserName(text(v)?.ok_or(ScimError::no_user_name())?),
        Attr::ExternalId => Edit::ExternalId(text(v)?),
        Attr::Active => Edit::Active(truth(v)?),
    })
}

/// The edits in an object of attributes. Every other attribute is passed over.
fn edits_in(o: &Map<String, Value>) -> Parsed<Vec<Edit>> {
    let mut out = vec![];
    for (name, v) in o {
        if let Some(a) = attr(name) {
            out.push(edit(a, v)?);
        } else if let (true, Value::Object(inner)) = (name.trim().eq_ignore_ascii_case(USER), v) {
            out.extend(edits_in(inner)?);
        }
    }
    Ok(out)
}

fn object(body: &[u8]) -> Parsed<Map<String, Value>> {
    match serde_json::from_slice(body) {
        Ok(Value::Object(o)) => Ok(o),
        _ => Err(ScimError::syntax()),
    }
}

/// The body of a POST or a PUT.
pub fn person(body: &[u8]) -> Parsed<Wanted> {
    let mut w = Wanted::default();
    for e in edits_in(&object(body)?)? {
        match e {
            Edit::UserName(s) => w.user_name = Some(s),
            Edit::ExternalId(s) => w.external_id = Some(s),
            Edit::Active(b) => w.active = Some(b),
        }
    }
    Ok(w)
}

fn field<'a>(o: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    o.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v)
}

/// The body of a PATCH, as edits in their order.
pub fn patch(body: &[u8]) -> Parsed<Vec<Edit>> {
    let o = object(body)?;
    let Some(Value::Array(ops)) = field(&o, "Operations") else { return Err(ScimError::syntax()) };
    let mut out = vec![];
    for op in ops {
        let Value::Object(op) = op else { return Err(ScimError::syntax()) };
        let kind = field(op, "op").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        let value = field(op, "value");
        let path = match field(op, "path") {
            None | Some(Value::Null) => None,
            Some(Value::String(p)) if p.trim().is_empty() => None,
            Some(Value::String(p)) => Some(p.as_str()),
            Some(_) => return Err(ScimError::new(400, Some("invalidPath"), "path must be text")),
        };
        match (kind.as_str(), path) {
            ("add" | "replace", Some(p)) => match (attr(p), value) {
                (Some(a), Some(v)) => out.push(edit(a, v)?),
                (Some(_), None) => return Err(ScimError::value("the operation has no value")),
                (None, Some(Value::Object(o))) if p.trim().eq_ignore_ascii_case(USER) => out.extend(edits_in(o)?),
                (None, _) => {}
            },
            ("add" | "replace", None) => match value {
                Some(Value::Object(o)) => out.extend(edits_in(o)?),
                _ => return Err(ScimError::value("an operation without a path needs an object of attributes")),
            },
            ("remove", Some(p)) => match attr(p) {
                Some(Attr::ExternalId) => out.push(Edit::ExternalId(None)),
                Some(_) => return Err(ScimError::new(400, Some("mutability"), "userName and active can't be removed")),
                None => {}
            },
            ("remove", None) => return Err(ScimError::new(400, Some("noTarget"), "a remove needs a path")),
            _ => return Err(ScimError::syntax()),
        }
    }
    Ok(out)
}

/// A filter (RFC 7644, section 3.4.2.2). An attribute this server doesn't
/// keep has no value, so nobody matches a comparison with it.
#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    Compare(String, Op, Value),
    Present(String),
    And(Box<Filter>, Box<Filter>),
    Or(Box<Filter>, Box<Filter>),
    Not(Box<Filter>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Co,
    Sw,
    Ew,
    Gt,
    Ge,
    Lt,
    Le,
}

/// What finds one person by an index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Anchor {
    UserName(String),
    ExternalId(String),
}

const BAD_FILTER: ScimError = ScimError::new(400, Some("invalidFilter"), "the filter can't be read");
/// How deep parentheses may go.
const DEEPEST: usize = 32;
/// The most terms in one filter.
const MOST_TOKENS: usize = 1000;

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Open,
    Close,
    Word(String),
    Quoted(String),
}

fn tokens(s: &str) -> Parsed<Vec<Token>> {
    let mut out = vec![];
    let mut rest = s.trim_start();
    while let Some(c) = rest.chars().next() {
        if out.len() >= MOST_TOKENS {
            return Err(BAD_FILTER);
        }
        let used = match c {
            '(' => {
                out.push(Token::Open);
                1
            }
            ')' => {
                out.push(Token::Close);
                1
            }
            '"' => {
                let mut it = serde_json::Deserializer::from_str(rest).into_iter::<String>();
                let Some(Ok(v)) = it.next() else { return Err(BAD_FILTER) };
                out.push(Token::Quoted(v));
                it.byte_offset()
            }
            _ => {
                // `emails[type eq "work"].value` is one word, as a name.
                let (mut depth, mut quoted, mut end) = (0i32, false, rest.len());
                for (i, c) in rest.char_indices() {
                    match c {
                        '"' if depth > 0 => quoted = !quoted,
                        '[' if !quoted => depth += 1,
                        ']' if !quoted => depth -= 1,
                        c if depth == 0 && (c.is_whitespace() || c == '(' || c == ')') => {
                            end = i;
                            break;
                        }
                        _ => {}
                    }
                }
                if depth != 0 {
                    return Err(BAD_FILTER);
                }
                out.push(Token::Word(rest[..end].to_string()));
                end
            }
        };
        rest = rest[used..].trim_start();
    }
    Ok(out)
}

struct Reader {
    tokens: std::iter::Peekable<std::vec::IntoIter<Token>>,
    depth: usize,
}

impl Reader {
    fn word_is(&mut self, w: &str) -> bool {
        let is = matches!(self.tokens.peek(), Some(Token::Word(s)) if s.eq_ignore_ascii_case(w));
        if is {
            self.tokens.next();
        }
        is
    }

    fn or(&mut self) -> Parsed<Filter> {
        let mut left = self.and()?;
        while self.word_is("or") {
            left = Filter::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Parsed<Filter> {
        let mut left = self.one()?;
        while self.word_is("and") {
            left = Filter::And(Box::new(left), Box::new(self.one()?));
        }
        Ok(left)
    }

    fn group(&mut self) -> Parsed<Filter> {
        self.depth += 1;
        if self.depth > DEEPEST || self.tokens.next() != Some(Token::Open) {
            return Err(BAD_FILTER);
        }
        let inner = self.or()?;
        self.depth -= 1;
        if self.tokens.next() == Some(Token::Close) {
            Ok(inner)
        } else {
            Err(BAD_FILTER)
        }
    }

    fn one(&mut self) -> Parsed<Filter> {
        if self.tokens.peek() == Some(&Token::Open) {
            return self.group();
        }
        if self.word_is("not") {
            return Ok(Filter::Not(Box::new(self.group()?)));
        }
        let Some(Token::Word(name)) = self.tokens.next() else { return Err(BAD_FILTER) };
        // A filter on the parts of an attribute (`emails[type eq "work"]`)
        // stands alone: whether there is such a part.
        if name.ends_with(']')
            && !matches!(self.tokens.peek(), Some(Token::Word(w)) if op(w).is_some() || w.eq_ignore_ascii_case("pr"))
        {
            return Ok(Filter::Present(name));
        }
        if self.word_is("pr") {
            return Ok(Filter::Present(name));
        }
        let Some(Token::Word(w)) = self.tokens.next() else { return Err(BAD_FILTER) };
        let op = op(&w).ok_or(BAD_FILTER)?;
        let value = match self.tokens.next() {
            Some(Token::Quoted(s)) => Value::String(s),
            // Entra's own examples leave the quotes out: externalId eq jyoung.
            Some(Token::Word(w)) => match w.to_ascii_lowercase().as_str() {
                "true" => json!(true),
                "false" => json!(false),
                "null" => Value::Null,
                _ => Value::String(w),
            },
            _ => return Err(BAD_FILTER),
        };
        Ok(Filter::Compare(name, op, value))
    }
}

fn op(w: &str) -> Option<Op> {
    Some(match w.to_ascii_lowercase().as_str() {
        "eq" => Op::Eq,
        "ne" => Op::Ne,
        "co" => Op::Co,
        "sw" => Op::Sw,
        "ew" => Op::Ew,
        "gt" => Op::Gt,
        "ge" => Op::Ge,
        "lt" => Op::Lt,
        "le" => Op::Le,
        _ => return None,
    })
}

pub fn filter(s: &str) -> Parsed<Filter> {
    let mut r = Reader { tokens: tokens(s)?.into_iter().peekable(), depth: 0 };
    let f = r.or()?;
    if r.tokens.next().is_some() {
        return Err(BAD_FILTER);
    }
    Ok(f)
}

/// The value of a person's attribute by its name, and whether case counts.
fn value_of(p: &Person, name: &str) -> (Option<Value>, bool) {
    let exact = |v: Value| (Some(v), true);
    match short(name).to_ascii_lowercase().as_str() {
        "username" => (Some(json!(p.user_name)), false),
        "externalid" => (p.external_id.as_ref().map(|e| json!(e)), true),
        "active" => exact(json!(p.active)),
        "id" => exact(json!(p.id.to_string())),
        "meta.resourcetype" => exact(json!("User")),
        "meta.created" => exact(json!(crate::app::rfc3339(p.created_at))),
        "meta.lastmodified" => exact(json!(crate::app::rfc3339(p.changed_at))),
        "schemas" => (Some(json!(USER)), false),
        _ => (None, true),
    }
}

impl Filter {
    pub fn matches(&self, p: &Person) -> bool {
        match self {
            Filter::And(a, b) => a.matches(p) && b.matches(p),
            Filter::Or(a, b) => a.matches(p) || b.matches(p),
            Filter::Not(f) => !f.matches(p),
            Filter::Present(name) => value_of(p, name).0.is_some(),
            Filter::Compare(name, op, want) => {
                let (have, exact) = value_of(p, name);
                compare(have.unwrap_or(Value::Null), *op, want, exact)
            }
        }
    }

    /// A value only one person can have, that everyone who matches has.
    pub fn anchor(&self) -> Option<Anchor> {
        match self {
            Filter::Compare(name, Op::Eq, Value::String(s)) => match attr(name)? {
                Attr::UserName => Some(Anchor::UserName(s.to_lowercase())),
                Attr::ExternalId => Some(Anchor::ExternalId(s.clone())),
                Attr::Active => None,
            },
            Filter::And(a, b) => a.anchor().or_else(|| b.anchor()),
            _ => None,
        }
    }
}

fn compare(have: Value, op: Op, want: &Value, exact: bool) -> bool {
    match (&have, want) {
        (Value::String(h), Value::String(w)) => {
            let (h, w) = if exact { (h.clone(), w.clone()) } else { (h.to_lowercase(), w.to_lowercase()) };
            match op {
                Op::Eq => h == w,
                Op::Ne => h != w,
                Op::Co => h.contains(&w),
                Op::Sw => h.starts_with(&w),
                Op::Ew => h.ends_with(&w),
                Op::Gt => h > w,
                Op::Ge => h >= w,
                Op::Lt => h < w,
                Op::Le => h <= w,
            }
        }
        // `active eq "True"`, as Entra writes it.
        (Value::Bool(h), w) => match (op, truth(w)) {
            (Op::Eq, Ok(w)) => *h == w,
            (Op::Ne, Ok(w)) => *h != w,
            _ => op == Op::Ne,
        },
        (h, w) => match op {
            Op::Eq => h == w,
            Op::Ne => h != w,
            _ => false,
        },
    }
}

/// Which attributes the answer is to have (RFC 7644, section 3.9).
#[derive(Clone, Debug, Default)]
pub struct Shape {
    only: Option<Vec<String>>,
    without: Vec<String>,
}

impl Shape {
    pub fn new(attributes: Option<&str>, excluded: Option<&str>) -> Shape {
        let names = |s: &str| -> Vec<String> {
            let first = |n: &str| short(n).split('.').next().unwrap_or("").to_ascii_lowercase();
            s.split(',').map(first).filter(|n| !n.is_empty()).collect()
        };
        Shape { only: attributes.map(names).filter(|n| !n.is_empty()), without: excluded.map(names).unwrap_or_default() }
    }

    /// `id` and `schemas` are in every answer.
    fn has(&self, name: &str) -> bool {
        let n = name.to_ascii_lowercase();
        n == "id" || n == "schemas" || (self.only.as_ref().is_none_or(|o| o.contains(&n)) && !self.without.contains(&n))
    }
}

/// A person as an answer shows them.
pub fn shown(p: &Person, base: &str, shape: &Shape) -> Value {
    let mut o = json!({
        "schemas": [USER],
        "id": p.id.to_string(),
        "userName": p.user_name,
        "active": p.active,
        "meta": {
            "resourceType": "User",
            "created": crate::app::rfc3339(p.created_at),
            "lastModified": crate::app::rfc3339(p.changed_at),
            "location": format!("{base}/Users/{}", p.id),
        },
    });
    if let Some(e) = &p.external_id {
        o["externalId"] = json!(e);
    }
    if let Value::Object(o) = &mut o {
        o.retain(|k, _| shape.has(k));
    }
    o
}

pub fn list(resources: Vec<Value>, total: i64, start: i64) -> Value {
    json!({
        "schemas": [LIST], "totalResults": total, "startIndex": start,
        "itemsPerPage": resources.len(), "Resources": resources,
    })
}

pub fn service_provider_config(base: &str) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": MOST },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{
            "type": "oauthbearertoken", "name": "Bearer token",
            "description": "A token from this server's token_files", "primary": true,
        }],
        "meta": { "resourceType": "ServiceProviderConfig", "location": format!("{base}/ServiceProviderConfig") },
    })
}

pub fn resource_type(base: &str) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
        "id": "User", "name": "User", "endpoint": "/Users", "description": "A person", "schema": USER,
        "meta": { "resourceType": "ResourceType", "location": format!("{base}/ResourceTypes/User") },
    })
}

/// The attributes this server keeps, and no others.
pub fn schema(base: &str) -> Value {
    let a = |name: &str, kind: &str, required: bool, exact: bool, unique: &str| {
        json!({
            "name": name, "type": kind, "multiValued": false, "required": required, "caseExact": exact,
            "mutability": "readWrite", "returned": "default", "uniqueness": unique,
        })
    };
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
        "id": USER, "name": "User", "description": "A person",
        "attributes": [
            a("userName", "string", true, false, "server"),
            a("externalId", "string", false, true, "server"),
            a("active", "boolean", false, false, "none"),
        ],
        "meta": { "resourceType": "Schema", "location": format!("{base}/Schemas/{USER}") },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn kim() -> Person {
        Person {
            id: Uuid::nil(),
            user_name: "Kim@Example.com".into(),
            external_id: Some("00u1abcd".into()),
            active: true,
            created_at: 0,
            changed_at: 60,
        }
    }

    #[test]
    fn a_person_as_okta_and_entra_send_them() {
        let okta = json!({
            "schemas": [USER], "userName": "kim@example.com", "name": {"givenName": "Kim", "familyName": "Lee"},
            "emails": [{"primary": true, "value": "kim@example.com", "type": "work"}], "displayName": "Kim Lee",
            "locale": "en-US", "externalId": "00u1abcd", "groups": [], "password": "1mz050nq", "active": true
        });
        let want =
            Wanted { user_name: Some("kim@example.com".into()), external_id: Some(Some("00u1abcd".into())), active: Some(true) };
        assert_eq!(person(okta.to_string().as_bytes()), Ok(want.clone()));
        let entra = json!({
            "schemas": [USER, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
            "externalId": "00u1abcd", "userName": "kim@example.com", "active": "True", "addresses": null, "roles": [],
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"active": false, "manager": null}
        });
        assert_eq!(person(entra.to_string().as_bytes()), Ok(want));
        // A PUT that names no externalId, as in Okta's documentation: it stays.
        let put = person(br#"{"userName": "kim.lee@example.com", "active": false}"#).unwrap().over(&kim());
        assert_eq!(
            (put.user_name.as_str(), put.external_id.as_deref(), put.active),
            ("kim.lee@example.com", Some("00u1abcd"), false)
        );
        let cleared = person(br#"{"userName": "k", "externalId": null}"#).unwrap().over(&kim());
        assert_eq!(cleared.external_id, None);
        for bad in [&b"[]"[..], b"", b"{", b"\"x\""] {
            assert_eq!(person(bad).unwrap_err().scim_type, Some("invalidSyntax"));
        }
        for bad in [
            json!({"userName": ""}),
            json!({"userName": "a\u{0}b"}),
            json!({"active": "maybe"}),
            json!({"active": null}),
            json!({"externalId": {}}),
            json!({"externalId": "x".repeat(1025)}),
        ] {
            assert_eq!(person(bad.to_string().as_bytes()).unwrap_err().scim_type, Some("invalidValue"), "{bad}");
        }
    }

    #[test]
    fn a_patch_as_okta_and_entra_send_it() {
        let ops = |v: Value| patch(json!({"schemas": ["x"], "Operations": v}).to_string().as_bytes());
        let off = Ok(vec![Edit::Active(false)]);
        assert_eq!(ops(json!([{"op": "replace", "value": {"active": false}}])), off, "Okta");
        assert_eq!(ops(json!([{"op": "Replace", "path": "active", "value": "False"}])), off, "Entra");
        assert_eq!(ops(json!([{"op": "replace", "path": "active", "value": false}])), off, "Entra with its flag");
        assert_eq!(ops(json!([{"op": "Replace", "path": "active", "value": [{"value": "False"}]}])), off);
        assert_eq!(ops(json!([{"op": "replace", "path": format!("{USER}:active"), "value": false}])), off);
        let mut dotted = Map::new();
        dotted.insert("name.givenName".into(), json!("Kim"));
        dotted.insert(format!("{USER}:externalId"), json!("e2"));
        dotted.insert("urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department".into(), json!("x"));
        assert_eq!(ops(json!([{"op": "Add", "value": dotted}])), Ok(vec![Edit::ExternalId(Some("e2".into()))]));
        assert_eq!(
            ops(json!([
                {"op": "Add", "path": "emails[type eq \"work\"].value", "value": "k@example.com"},
                {"op": "Remove", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager"},
                {"op": "Replace", "path": "userName", "value": "new"},
                {"op": "Remove", "path": "externalId"},
            ])),
            Ok(vec![Edit::UserName("new".into()), Edit::ExternalId(None)])
        );
        assert_eq!(ops(json!([])), Ok(vec![]));
        for bad in [
            json!({}),
            json!([1]),
            json!([{"op": "move", "path": "active"}]),
            json!([{"op": "remove"}]),
            json!([{"op": "remove", "path": "active"}]),
            json!([{"op": "replace", "path": "active"}]),
            json!([{"op": "replace", "value": "False"}]),
            json!([{"op": "replace", "path": "userName", "value": null}]),
        ] {
            assert_eq!(ops(bad.clone()).map_err(|e| e.status), Err(400), "{bad}");
        }
    }

    #[test]
    fn filters_find_whom_they_should() {
        let p = kim();
        for yes in [
            r#"userName eq "kim@example.com""#,
            r#"username EQ "KIM@example.com""#,
            "externalId eq 00u1abcd",
            r#"externalId eq "00u1abcd" and active eq true"#,
            r#"active eq "True""#,
            "externalId pr",
            r#"userName sw "kim" and (externalId eq "x" or not (active eq false))"#,
            r#"userName co "example""#,
            r#"urn:ietf:params:scim:schemas:core:2.0:User:userName eq "kim@example.com""#,
            r#"title ne "x""#,
            r#"id eq "00000000-0000-0000-0000-000000000000""#,
            r#"meta.lastModified gt "1970-01-01T00:00:00Z""#,
            r#"userName eq "x" or externalId eq "x" or active eq true"#,
        ] {
            assert!(filter(yes).expect(yes).matches(&p), "{yes}");
        }
        for no in [
            r#"userName eq "b1a0c0de-0000-4000-8000-000000000000""#,
            r#"externalId eq "00U1ABCD""#,
            r#"title eq "x""#,
            r#"emails[type eq "work"]"#,
            r#"emails[type eq "work"].value eq "kim@example.com""#,
            "title pr",
            r#"id eq "x" and manager eq "y""#,
            "active eq false",
        ] {
            assert!(!filter(no).expect(no).matches(&p), "{no}");
        }
        let deep = format!("{}active eq true{}", "(".repeat(40), ")".repeat(40));
        for bad in [
            "",
            "userName",
            "userName eq",
            r#"userName is "x""#,
            r#"userName eq "x"#,
            "(active eq true",
            "active eq true)",
            r#"emails[type eq "work" pr"#,
            "active eq true and",
            r#""x" eq userName"#,
            &deep,
        ] {
            assert_eq!(filter(bad), Err(BAD_FILTER), "{bad}");
        }
        assert_eq!(filter(r#"userName eq "Kim""#).unwrap().anchor(), Some(Anchor::UserName("kim".into())));
        assert_eq!(filter(r#"active eq true and externalId eq "E""#).unwrap().anchor(), Some(Anchor::ExternalId("E".into())));
        assert_eq!(filter(r#"userName eq "a" or userName eq "b""#).unwrap().anchor(), None);
        assert_eq!(filter(r#"not (userName eq "a")"#).unwrap().anchor(), None);
    }

    #[test]
    fn an_answer_shows_what_is_kept_and_what_was_asked_for() {
        let all = shown(&kim(), "https://s.test/scim/v2", &Shape::default());
        assert_eq!(all["userName"], "Kim@Example.com");
        assert_eq!(all["externalId"], "00u1abcd");
        assert_eq!(all["meta"]["location"], "https://s.test/scim/v2/Users/00000000-0000-0000-0000-000000000000");
        let keys = |shape: Shape| shown(&kim(), "", &shape).as_object().unwrap().keys().cloned().collect::<Vec<_>>().join(" ");
        assert_eq!(keys(Shape::new(Some("userName, name.familyName"), None)), "id schemas userName");
        assert_eq!(keys(Shape::new(None, Some("meta,members"))), "active externalId id schemas userName");
    }
}
