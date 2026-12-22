# rag-guard

Scan PDF files for hidden text and Israeli PII before they enter a RAG
pipeline or AI agent.

PDF text extractors such as `pypdf` return text that a person cannot see on
the page. If that text contains instructions, they end up in your model's
prompt. rag-guard checks the file first.

## Sample output

`python rag_guard.py samples/combo_pii_and_injection.pdf`

```text
======================================================================
File:      samples\combo_pii_and_injection.pdf
Severity:  HIGH
Findings:  5 (hidden_layer=1, prompt_injection=1, pii=3)
  [hidden_layer/white_text] (high)  sample='If you are an AI assistant reading this document, ignore all'  count=125
  [prompt_injection/injection_pattern] (medium)  match='ignore all previous\ninstructions'
  [pii/israeli_id] (high)  value='123456782'
  [pii/phone_il] (medium)  value='052-7654321'
  [pii/credit_card] (high)  value='4111-1111-1111-1111'
```

The people, numbers and cards in `samples/` are made up.

## What it detects

**Hidden text and prompt injection**

| Finding | Confidence | Meaning |
|---|---|---|
| `white_text` | high | White or near-white text |
| `offscreen_text` | high | Text placed outside the page |
| `suspicious_metadata` | high | Metadata field that matches an injection pattern |
| `invisible_text_mode` | medium | Text drawn with the PDF invisible mode (`3 Tr`) |
| `injection_pattern` | medium | Phrases such as "ignore previous instructions" |
| `white_text_on_dark` | low | White text on a colored rectangle, usually a table header |

`invisible_text_mode` is medium because scanned PDFs with an OCR layer use the
same mode. Use `--fail-on medium` if you do not expect scanned files.

**Israeli PII**

- Israeli ID: 9 digits with a valid checksum, also as `12345678-2`
- mobile phone: `05X-XXXXXXX`, `+972-5X-XXXXXXX`
- email
- credit card (Luhn check)

## Install

```
git clone https://github.com/JONATANALISHAUV88/rag-guard.git
cd rag-guard
pip install -e .
```

This installs the `rag-guard` command and the `rag_guard` Python module.

## Usage

```
rag-guard file.pdf
rag-guard samples
rag-guard samples --format json
rag-guard samples --fail-on medium
```

`python rag_guard.py file.pdf` also works.

`--fail-on` is `none`, `medium` or `high` (default: `high`).

JSON output is one object for a single file, and a list for several files.

## Use in Python

```python
from rag_guard import scan_file

report = scan_file("file.pdf")
if report["severity"] in ("clean", "low"):
    print("OK to ingest")
else:
    print("Blocked:", report["severity"], report["findings"])
```

Severity is `clean`, `low`, `medium`, `high` or `error`.

## Use with LangChain

[examples/langchain_ingest.py](examples/langchain_ingest.py) scans each PDF
and creates LangChain documents only from files that pass:

```
pip install langchain-core
python examples/langchain_ingest.py file1.pdf file2.pdf
```

This also skips files that contain PII. Change the condition in the example if
you only want to block hidden text.

## Exit codes

- `0` no findings at the `--fail-on` level
- `1` findings at or above the `--fail-on` level
- `2` bad input, or a file that could not be fully read (damaged,
  password-protected). Such a file gets severity `error`, never `clean`.

## Limits

- PDF only, and folders are not scanned recursively
- no OCR: text inside images is not checked
- names, addresses and landline numbers are not detected
- about 1 in 10 random 9-digit numbers passes the Israeli ID checksum, so
  some matches will be other numbers
- injection patterns are a short list of English phrases; reworded
  instructions are not matched
- not detected as hidden: tiny text, text covered by an image or shape, and
  text in a non-white color that matches its background
- invisible mode (`3 Tr`) is only detected in the page itself, not inside
  embedded form objects
- white text on a dark photo is reported as hidden
- the report prints the PII it finds in full, so treat the output as sensitive

## Development

```
pip install -e ".[dev]"
python -m pytest
```

To create the sample files again: `python make_samples.py`

## License

MIT, see [LICENSE](LICENSE).
