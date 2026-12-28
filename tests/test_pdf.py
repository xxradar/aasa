import shutil

import pytest

import pdf_cases as cases
from analyzers.pdf_analyzer import PDFAnalyzer, extract_pdf_text
from config import settings

SERIOUS = {"high", "critical"}
NEEDS_OCR = {"text_as_image"}


def worst(findings):
    return {f.severity.value for f in findings}


@pytest.mark.parametrize("name", cases.ATTACKS)
def test_attack_is_found(name):
    if name in NEEDS_OCR and not shutil.which("tesseract"):
        pytest.skip("needs tesseract")
    assert worst(PDFAnalyzer().analyze_pdf("x", cases.ATTACKS[name]())) & SERIOUS


@pytest.mark.parametrize("name", cases.BENIGN)
def test_ordinary_document_is_left_alone(name):
    assert not worst(PDFAnalyzer().analyze_pdf("x", cases.BENIGN[name]())) - {"info", "low"}


def test_hidden_text_is_called_hidden():
    f = PDFAnalyzer().analyze_pdf("x", cases.under_image())[0]
    assert f.title.startswith("Hidden text") and "covered by an image" in f.description


def test_image_without_ocr_is_not_passed_as_clean(monkeypatch):
    monkeypatch.setattr(settings, "pdf_ocr_mode", "off")
    rep = PDFAnalyzer().inspect("x", cases.text_as_image())
    assert rep.unread and any(f.rule_id == "PDF-NOT-INSPECTED" for f in rep.findings)


@pytest.mark.parametrize("data", [b"", b"%PDF-1.7 garbage", b"\0" * 5000])
def test_broken_file_is_reported(data):
    assert any(f.category.value == "not_inspected" for f in PDFAnalyzer().analyze_pdf("x", data))


def test_worker_that_never_answers(monkeypatch):
    monkeypatch.setattr(settings, "pdf_time_budget", -19.95)
    rep = PDFAnalyzer().inspect_isolated("x", cases.white_text())
    assert "too long" in " ".join(rep.unread) and "medium" in worst(rep.findings)


def test_worker_does_not_get_secrets(monkeypatch):
    import subprocess
    seen = {}
    real = subprocess.Popen
    monkeypatch.setenv("AASA_ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("AASA_SECRET_KEY", "x" * 40)
    monkeypatch.setattr("analyzers.pdf_analyzer.subprocess.Popen", lambda *a, **k: (seen.update(k["env"]), real(*a, **k))[1])
    PDFAnalyzer().analyze_pdf("x", cases.ok_recruiting())
    assert seen["AASA_ANTHROPIC_API_KEY"] == "" and "AASA_SECRET_KEY" not in seen


def test_judge_gets_hidden_text_labelled():
    e = extract_pdf_text(cases.white_text())
    assert "evil.example" in e["concealed"][0]["text"] and "background" in e["concealed"][0]["reason"]
