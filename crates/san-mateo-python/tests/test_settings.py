"""The shared ``[san_mateo]`` TOML table (ADR 0017)."""

from __future__ import annotations

import pathlib

import pytest

import san_mateo

EMBEDDED = """
[app]
name = "my-agent"

[san_mateo]
environment = "prod"
catalog = "providers.yaml"

[[san_mateo.integration]]
key = "github"
provider = "github"
client_id = "Iv1.0123456789abcdef"
client_secret_env = "GITHUB_CLIENT_SECRET"
scopes = ["repo"]
"""

REMOTE = """
[san_mateo]
remote = { url = "https://sm.example.com", token_env = "SM_GRANT_TOKEN" }

[[san_mateo.integration]]
key = "github"
provider = "github"
"""


def test_a_document_gives_its_san_mateo_table() -> None:
    s = san_mateo.Settings.from_document(EMBEDDED)
    assert s.environment == "prod"
    assert not s.is_remote
    assert s.remote is None
    assert s.catalog == pathlib.Path("providers.yaml")
    assert s.integrations == [
        {
            "key": "github",
            "provider": "github",
            "client_id": "Iv1.0123456789abcdef",
            "client_secret_env": "GITHUB_CLIENT_SECRET",
            "scopes": ["repo"],
            "app_link": None,
        }
    ]


def test_a_github_app_has_its_public_link() -> None:
    text = '[[integration]]\nkey = "app"\nprovider = "github-app"\napp_link = "{}"\n'
    link = "https://github.com/apps/my-app"
    s = san_mateo.Settings.from_toml(text.format(link))
    assert s.integrations[0]["app_link"] == link
    with pytest.raises(san_mateo.InvalidInput, match="integration.app_link"):
        san_mateo.Settings.from_toml(text.format("http://github.com/apps/my-app"))


def test_the_section_alone_has_the_default_environment() -> None:
    s = san_mateo.Settings.from_toml('[[integration]]\nkey = "a"\nprovider = "acme"\n')
    assert s.environment == "dev"
    assert s.bind is None
    assert "integrations=1" in repr(s)


def test_load_reads_a_file(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "agent.toml"
    path.write_text(REMOTE)
    s = san_mateo.Settings.load(path)
    assert s.is_remote
    assert s.remote == {"url": "https://sm.example.com", "token_env": "SM_GRANT_TOKEN"}


def test_load_of_a_missing_file_is_an_os_error(tmp_path: pathlib.Path) -> None:
    with pytest.raises(OSError):
        san_mateo.Settings.load(tmp_path / "missing.toml")


def test_a_secret_value_in_the_file_is_refused() -> None:
    text = '[[integration]]\nkey = "a"\nprovider = "acme"\nclient_secret = "s3cret"\n'
    with pytest.raises(san_mateo.InvalidInput) as info:
        san_mateo.Settings.from_toml(text)
    assert info.value.code == "invalid_body"
    assert info.value.status == 400
    # InvalidInput is also a ValueError, for plain Python code.
    assert isinstance(info.value, ValueError)


def test_a_remote_file_cannot_hold_client_settings() -> None:
    text = REMOTE.replace('provider = "github"', 'provider = "github"\nclient_id = "x"')
    with pytest.raises(san_mateo.InvalidInput, match="client_id"):
        san_mateo.Settings.from_document(text)


def test_a_document_with_no_table_is_refused() -> None:
    with pytest.raises(san_mateo.InvalidInput, match=r"\[san_mateo\]"):
        san_mateo.Settings.from_document("[app]\nname = 'x'\n")


def test_a_duplicate_integration_key_is_refused() -> None:
    text = '[[integration]]\nkey = "a"\nprovider = "x"\n[[integration]]\nkey = "a"\nprovider = "y"\n'
    with pytest.raises(san_mateo.InvalidInput, match="unique"):
        san_mateo.Settings.from_toml(text)
