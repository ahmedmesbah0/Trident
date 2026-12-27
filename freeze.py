from blue.lab import sample
import json, pathlib, copy
from jsonschema import validate, ValidationError

out = pathlib.Path("contracts")
out.mkdir(exist_ok=True)


def schema(x):
    # schema(): example -> JSON Schema — بيبني سكيمة من مثال بشكل متكرّر
    if isinstance(x, dict):
        return dict(
            type="object",
            properties={k: schema(v) for k, v in x.items()},
            required=list(x),
        )
    if isinstance(x, list):
        return dict(type="array", minItems=1, items=schema(x[0]))
    return (
        dict(type="integer", minimum=0)
        if type(x) == int
        else dict(type="string", minLength=1)
    )


s = {k: schema(sample[k]) for k in ("profile", "finding", "incident")}
s["profile"]["properties"]["criticality_tier"].update(minimum=1, maximum=4)
s["finding"]["properties"]["exploit_status"]["enum"] = ["verified"]
for k in ["finding", "incident"]:
    s[k]["properties"]["schema_version"]["enum"] = ["1.0"]
i = s["incident"]["properties"]
i["revision"]["minimum"] = 1
for k in ("mttd_sec", "mttc_sec", "mttr_sec"):
    i[k]["type"] = "number"
for k in "finding_id approval_id contained_at recovered_at mttc_sec mttr_sec started_at mttd_sec".split():
    i[k]["type"] = [i[k]["type"], "null"]


def write(k, d):
    # write(): write a contract file — بيكتب ملف العقد بالصيغة المتفق عليها
    (out / (k + ".json")).write_text(json.dumps(d, indent=2) + "\n")


paths = {}
for k, path in zip(s, ["assets/profile", "findings", "incidents"]):
    validate(sample[k], s[k])
    bad = sample[k].copy()
    del bad[next(iter(bad))]
    try:
        validate(bad, s[k])
        raise AssertionError
    except ValidationError:
        pass
    write(k + ".invalid", bad)
    write(k, s[k])
    body = {"application/json": {"schema": {"$ref": "#/components/schemas/" + k}}}
    op = {
        "responses": {
            str(c): {"description": v}
            for c, v in [
                (200, "OK"),
                (201, "Created"),
                (409, "Conflict"),
                (422, "Invalid"),
            ]
        }
    }
    if k == "profile":
        op["parameters"] = [
            {
                "name": "asset_id",
                "in": "query",
                "required": True,
                "schema": {"type": "string"},
            }
        ]
        op["responses"]["200"]["content"] = body
    else:
        op["requestBody"] = dict(required=True, content=body)
    paths["/api/v1/" + path] = {"get" if k == "profile" else "post": op}
api = copy.deepcopy(s)
for field in api["incident"]["properties"].values():
    if isinstance(field["type"], list):
        field.update(type=field["type"][0], nullable=True)
write(
    "openapi",
    dict(
        openapi="3.0.3",
        info=dict(title="Blue peer exchange", version="1.0"),
        paths=paths,
        components=dict(schemas=api),
    ),
)
