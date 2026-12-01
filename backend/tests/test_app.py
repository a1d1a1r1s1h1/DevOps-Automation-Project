import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import app  # noqa: E402

client = app.test_client()


def test_hello():
    assert client.get("/").data == b"Hello, World!"


def test_image_page_and_file():
    assert b"/static/accesslens.jpg" in client.get("/image").data
    image = client.get("/static/accesslens.jpg")
    assert image.status_code == 200 and image.mimetype == "image/jpeg"


def test_health():
    assert client.get("/health").get_json()["status"] == "ok"


def test_policies():
    names = client.get("/api/policies").get_json()
    assert "scoped-storage" in names
    assert client.get("/api/policies/scoped-storage").get_json()["Version"] == "2012-10-17"
    assert client.get("/api/policies/missing").status_code == 404
