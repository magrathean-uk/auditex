"""Google Reports token authorisation uses a distinct application and event vocabulary."""
from auditex.google_workspace.collectors import token_authorize_vocabulary


def test_google_token_authorisation_pins() -> None:
    assert token_authorize_vocabulary() == ("token", "authorize", frozenset({"client_id", "app_name", "scope"}))
