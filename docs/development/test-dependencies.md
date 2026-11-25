# Independent test dependencies

Production dependencies do not include the independent JSON Schema reference
validator. Core acceptance requires the test extra and its pinned transitive
closure; missing or mismatched tools stop the formal runner before collection
instead of accepting `pytest.importorskip` as successful coverage.

```powershell
python -m pip install -c constraints/core.txt -c constraints/test.txt -e ".[test]"
python tools/testing/run_test_group.py core
```

`constraints/test.txt` fixes pytest 9.1.1, jsonschema 4.23.0, attrs 24.2.0,
jsonschema-specifications 2024.10.1, referencing 0.35.1 and rpds-py 0.20.0.
No production dependency pins are changed. CI installs the test extra in its
disposable environment, and the vector job combines all three constraint layers.

The existing Windows repair environment isolates the five JSON Schema packages
from its production site-packages:

```powershell
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: --target D:/sylph-tr/.local/test-deps -c constraints/test.txt jsonschema==4.23.0
```

The formal **Core** runner automatically adds this exact local directory to its
test subprocess environment and validates every test pin. It never changes the
runtime service's import path. For a direct targeted pytest invocation, provide
the path explicitly in that shell:

```powershell
$env:PYTHONPATH = 'D:/sylph-tr/.local/test-deps'
.\.venv\Scripts\python.exe -m pytest tests/unit/test_sketch_guidance_schema.py tests/unit/test_structured_plan_transport.py
```

The local target contains ordinary test libraries only; no model weights,
production LoRA adapter, remote model call or proof experiment is involved.
