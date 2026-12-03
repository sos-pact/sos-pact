# Reports

One file per report:

```
reports/
  2026/
    SOS-2026-0001.yaml
    SOS-2026-0002.yaml
  2027/
    SOS-2027-0001.yaml
```

- `YYYY` is the year the report was accepted. `NNNN` counts up from `0001` inside that year. The file name is the report ID plus `.yaml`.
- IDs are never reused. A withdrawn report keeps its file and ID (status `withdrawn`, sensitive text removed).
- Format: [schema/report.v0.yaml](../schema/report.v0.yaml). Start from [schema/example.report.yaml](../schema/example.report.yaml) (fictional).
- Check your file: `python3 scripts/validate.py` from the repository root. It needs Python 3 and PyYAML.
- Reports here are public. Nothing about unpatched issues in someone else's software goes here: see [DISCLOSURE.md](../DISCLOSURE.md).
- Licence: CC-BY-4.0 ([LICENSE-DATA](../LICENSE-DATA)).
