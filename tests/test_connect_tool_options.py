"""Connect a tool, step 2: every option has a real label and a sentence, the form puts
what is needed first and the tuning behind "Advanced options", inputs fit their
content, and offline copies of a catalogue are not asked for as if they were secrets."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.plugins.api import credential_options, file_options
from teufelsberg.plugins.registry import available_plugins
from teufelsberg.web.sources import option_fields

from .conftest import csrf_header, login


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(make_settings())) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _builtin() -> list[tuple[str, type]]:
    return [
        (name, cls)
        for name, cls in sorted(available_plugins().items())
        if cls.__module__.startswith("teufelsberg.")
    ]


def _auto_title(key: str) -> str:
    """What pydantic writes when no title is given."""
    return key.replace("_", " ").title()


# --- texts ----------------------------------------------------------------------------------


def test_every_form_option_has_a_label_and_a_sentence() -> None:
    for name, cls in _builtin():
        schema = cls.options_model.model_json_schema()
        fields, _complex = option_fields(schema)
        for f in fields:
            prop = schema["properties"][f["key"]]
            where = f"{name}.{f['key']}"
            assert prop.get("title"), where
            assert prop["title"] != _auto_title(f["key"]), where
            assert not prop["title"].endswith("."), where
            assert prop.get("description"), where
            assert prop["description"].endswith("."), where
            assert "teufelsberg" not in (prop["title"] + prop["description"]).lower(), where


def test_option_fields_reads_choices_limits_units_and_groups() -> None:
    schema = {
        "properties": {
            "url": {"type": "string", "title": "Feed address", "description": "Where."},
            "format": {"enum": ["list", "csv"], "type": "string", "default": "list"},
            "interval_h": {"type": "integer", "default": 24, "minimum": 1, "maximum": 168},
            "threshold": {"type": "number", "default": 0.1, "minimum": 0.01, "maximum": 1},
            "kind": {"enum": ["c2", "malicious"], "type": "string", "x-teufelsberg-main": True},
            "key_file": {
                "anyOf": [{"type": "string", "x-teufelsberg-file": True}, {"type": "null"}]
            },
            "file": {
                "anyOf": [
                    {
                        "type": "string",
                        "x-teufelsberg-file": True,
                        "x-teufelsberg-offline": True,
                    },
                    {"type": "null"},
                ]
            },
        },
        "required": ["url"],
    }
    fields, complex_ = option_fields(schema)
    assert not complex_
    by = {f["key"]: f for f in fields}
    assert by["url"]["help"] == "Where."
    assert by["url"]["wide"]
    assert by["format"]["choices"] == ["list", "csv"]
    assert by["interval_h"]["min"] == 1
    assert by["interval_h"]["max"] == 168
    assert by["interval_h"]["unit"] == "hours"
    assert by["threshold"]["step"] == "any"
    assert not by["url"]["advanced"]  # required
    assert not by["key_file"]["advanced"]  # a credential
    assert not by["kind"]["advanced"]  # marked as a main option
    assert by["interval_h"]["advanced"]
    assert by["format"]["advanced"]
    assert by["file"]["offline"]
    assert not by["key_file"]["offline"]


def test_offline_copies_are_files_but_not_credentials() -> None:
    kev = available_plugins()["kev"].options_model
    assert "file" in file_options(kev)  # still YAML-only (ADR 0020)
    assert "file" not in credential_options(kev)
    ioc = available_plugins()["ioc-feed"].options_model
    # the key, and the certificate authority of a server with its own (pasted, stored encrypted)
    assert credential_options(ioc) == {
        "key_file",
        "ca_certificate",
        "client_certificate",
        "client_key_pem",
        "client_key_password",
    }


# --- the page -------------------------------------------------------------------------------


def _form(client: TestClient, plugin: str) -> str:
    r = client.get("/settings/sources/new", params={"plugin": plugin})
    assert r.status_code == 200
    assert " style=" not in r.text
    return r.text


def test_needed_options_come_first_and_tuning_is_folded(client: TestClient) -> None:
    page = _form(client, "m365")
    main, _, advanced = page.partition('<details class="advanced">')
    assert advanced, "the tuning options are folded"
    for key in ("tenant_id", "client_id", "certificate_file", "client_secret_file"):
        assert f'name="opt_{key}"' in main, key
    for key in ("publisher_id", "poll_interval_s", "first_lookback_s"):
        assert f'name="opt_{key}"' in advanced, key
    assert "Tenant ID" in main  # the label, not "Tenant Id"
    assert "Lapi Url" not in _form(client, "crowdsec")


def test_inputs_fit_their_content(client: TestClient) -> None:
    page = _form(client, "m365")
    poll = re.search(r'<input[^>]*name="opt_poll_interval_s"[^>]*>', page)
    assert poll
    tag = poll.group(0)
    for attr in ('type="number"', 'min="60"', 'max="3600"', 'class="input-num"'):
        assert attr in tag, attr
    assert "seconds" in page
    assert "Default: 300 seconds" in page
    ioc = _form(client, "ioc-feed")
    assert re.search(r'<select name="opt_format"[^>]*>', ioc)
    assert '<option value="csv">' in ioc
    assert re.search(r'<input[^>]*name="opt_url"[^>]*class="input-wide"', ioc)
    assert re.search(r'<input[^>]*name="name"[^>]*class="input-name"', ioc)


def test_offline_copies_are_not_asked_for(client: TestClient) -> None:
    page = _form(client, "kev")
    assert 'name="opt_file"' not in page
    assert "configuration file" in page  # where an offline copy is set instead
    # the only secret is the optional NVD key (ADR 0051), not the offline copy
    assert page.count('type="password"') == 1
    assert 'name="opt_nvd_key_file"' in page


def test_the_form_ends_with_a_bar_and_a_way_back(client: TestClient) -> None:
    page = _form(client, "opencanary")
    bar = page.split('class="next-bar', 1)[1]
    assert 'href="/settings/sources/new"' in bar
    assert "Create and show the setup" in bar
    # nothing to fold for a tool without options
    assert '<details class="advanced">' not in page


def test_a_number_from_the_form_is_still_checked(client: TestClient) -> None:
    token = csrf_header(client)["X-CSRF-Token"]
    r = client.post(
        "/settings/sources/new",
        data={
            "csrf_token": token,
            "plugin": "kev",
            "name": "kev-main",
            "opt_interval_h": "500",
        },
    )
    assert r.status_code == 422
    assert 'value="500"' in r.text  # kept for the correction
    assert "Check every: " in r.text  # the label, not options.interval_h
    assert "options.interval_h" not in r.text


def test_an_offline_copy_is_not_listed_as_a_missing_credential(client: TestClient) -> None:
    token = csrf_header(client)["X-CSRF-Token"]
    r = client.post(
        "/settings/sources/new",
        data={"csrf_token": token, "plugin": "kev", "name": "kev-main"},
    )
    assert r.status_code == 200, r.text
    page = client.get("/settings/sources/kev-main").text
    credentials = page.split('id="credentials"', 1)[1].split("</section>", 1)[0]
    assert "nvd_key_file" in credentials  # optional, for products with CPEs (ADR 0051)
    assert ">file<" not in credentials


def test_a_certificate_authority_is_pasted_in_a_text_box(client: TestClient) -> None:
    page = _form(client, "misp-feed")
    assert '<textarea name="opt_ca_certificate"' in page
    assert "Certificate authority (optional)" in page


def test_a_client_certificate_and_its_key_are_pasted_in_text_boxes(client: TestClient) -> None:
    page = _form(client, "taxii-feed")
    assert '<textarea name="opt_client_certificate"' in page
    assert '<textarea name="opt_client_key_pem"' in page
    assert 'type="password" name="opt_client_key_password"' in page
