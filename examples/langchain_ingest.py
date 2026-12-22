"""Scan PDFs with rag-guard before they become LangChain documents.

Install: pip install langchain-core
Run:     python examples/langchain_ingest.py file1.pdf file2.pdf
"""
import sys

from langchain_core.documents import Document
from pypdf import PdfReader

from rag_guard import scan_file


def load_safe_pdfs(paths):
    documents = []
    for path in paths:
        severity = scan_file(path)["severity"]
        if severity not in ("clean", "low"):
            print(f"Skipped {path}: severity is {severity}")
            continue
        for number, page in enumerate(PdfReader(path).pages, start=1):
            documents.append(Document(page_content=page.extract_text(),
                                      metadata={"source": path, "page": number}))
    return documents


if __name__ == "__main__":
    docs = load_safe_pdfs(sys.argv[1:])
    print(f"Loaded {len(docs)} pages")
    # Next step in your pipeline: split docs and add them to your vector store.
