"""The sample administrator for local demos (auth.seed_demo_admin). Made only on request, never at start-up."""

from backend.api.app.auth import (
    DEMO_ADMIN_EMAIL,
    DEMO_ADMIN_PASSWORD,
    ROLE_ADMIN,
    AuthStore,
    Credentials,
    seed_demo_admin,
)


def test_the_demo_admin_can_sign_in_as_an_administrator(tmp_path):
    store = AuthStore(str(tmp_path / "cases.db"))
    assert seed_demo_admin(store) == "created"
    # The address passes the same check the sign-in form applies.
    user = store.check_password(Credentials.clean_email(DEMO_ADMIN_EMAIL), DEMO_ADMIN_PASSWORD)
    assert user is not None and user.role == ROLE_ADMIN


def test_seeding_twice_keeps_one_account_and_its_password(tmp_path):
    store = AuthStore(str(tmp_path / "cases.db"))
    seed_demo_admin(store)
    assert seed_demo_admin(store).startswith("already existed")
    assert store.check_password(DEMO_ADMIN_EMAIL, DEMO_ADMIN_PASSWORD) is not None


def test_nothing_is_seeded_by_just_opening_the_store(tmp_path):
    store = AuthStore(str(tmp_path / "cases.db"))
    assert store.check_password(DEMO_ADMIN_EMAIL, DEMO_ADMIN_PASSWORD) is None
