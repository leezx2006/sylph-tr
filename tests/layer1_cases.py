"""Hand-authored public protocol requirements; no evaluator/reference content."""
from copy import deepcopy

SOURCE = (
    "Alice and Bob participate in session s1. Alice owns signing key sk_A. "
    "Only Alice initially knows m and sk_A. Alice signs m with sk_A producing sig. "
    "Alice sends m and sig to Bob. Bob checks the signature over m before accepting. "
    "The source does not specify how Bob trusts Alice's public key."
)
MODULES = {
    "participants": ["facts"], "cryptography": ["facts"],
    "initial_trust": ["facts"], "interaction": ["facts"],
    "state_and_threat": ["state_facts", "threat_facts"],
    "goals": ["functional_facts", "security_facts"],
}


def known(value):
    return {"status": "specified", "value": value, "question": ""}


def unknown(question="Not specified in source", status="not_stated"):
    return {"status": status, "value": None, "question": question}


def evidence(quote=SOURCE):
    return {"document_id": "original", "kind": "original_explicit",
            "spans": [{"start": SOURCE.index(quote), "end": SOURCE.index(quote) + len(quote), "quote": quote}]}


def fact(identity, kind, fields, quote=SOURCE):
    return {"id": identity, "kind": kind, "fields": fields, "source": evidence(quote)}


def structure():
    objects = []
    for identity, kind, name in [("s1", "session", "s1"), ("alice", "role", "Alice"),
                                 ("bob", "role", "Bob"), ("sk", "key", "sk_A"),
                                 ("m", "data", "m"), ("sig", "data", "sig"),
                                 ("msg", "message", "Alice response")]:
        objects.append({"id": identity, "kind": kind, "name": name, "aliases": [],
                        "scope": known("protocol" if identity == "s1" else "s1"), "source": evidence()})
    modules = {key: {bucket: [] for bucket in buckets} for key, buckets in MODULES.items()}
    modules["participants"]["facts"] = [fact("role_a", "participant", {
        "role": known("alice"), "duties": known("sign and send m"),
        "identity": unknown(), "instance_scope": known("s1")})]
    modules["initial_trust"]["facts"] = [fact("key_a", "key", {
        "key": known("sk"), "owners": known(["alice"]), "knowers": known(["alice"]), "knowers_complete": known(True),
        "uses": known(["sign"]), "key_kind": known("signing_private"),
        "acquisition": known("initial"), "trust_basis": unknown("How is the key identity trusted?"),
        "paired_with": unknown()}), fact("know_m", "knowledge", {
        "holder": known("alice"), "values": known(["m", "sk"]),
        "when": known("initial"), "acquisition": known("initial")})]
    modules["cryptography"]["facts"] = [fact("sign_m", "operation", {
        "primitive": known("sign"), "actor": known("alice"), "inputs": known(["m"]),
        "key": known("sk"), "outputs": known(["sig"]), "binds": known(["m"]),
        "composition": known("sign(m, sk_A)"), "scope": known("s1")})]
    return {"schema_version": "sylph-tr.layer1-structure/1.0", "objects": objects,
            "modules": modules, "relations": [], "statements": [{
                "id": "statement_1", "source": evidence(), "fact_ids": ["role_a", "key_a", "know_m", "sign_m"],
                "status": "mapped", "note": "Public hand-authored contract fixture; not completeness evidence."}]}


def documents():
    return [{"id": "original", "kind": "original", "text": SOURCE}]


def all_facts(value):
    return [f for module in value["modules"].values() for rows in module.values() for f in rows]


def replace_field(value, identity, field, cell):
    result = deepcopy(value)
    next(f for f in all_facts(result) if f["id"] == identity)["fields"][field] = cell
    return result


def extraction_proposal(canonical):
    """Wire fixture for this one-paragraph SOURCE, independent of its compiler."""
    value = deepcopy(canonical)
    def ids(quotes):
        assert all(quote == SOURCE for quote in quotes), 'fixture only models the complete single source paragraph'
        return ['source_0001' for _ in quotes]
    for row in value['sections'].values():
        row['citation_ids'] = ids(row.pop('quotes'))
    s = value['structure']
    for row in [*s['objects'], *all_facts(s), *s['relations'], *s['statements']]:
        source = row['source']
        row['source'] = {'kind': source['kind'], 'citation_ids': ids([span['quote'] for span in source['spans']])}
    return {'schema_version': 'sylph-tr.layer1-extraction/2.0', **value}
