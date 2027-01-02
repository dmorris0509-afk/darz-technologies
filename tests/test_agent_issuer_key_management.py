import hashlib
import tempfile
import unittest

from darztech.agent.issuer_key_management import IssuerKeyManager, MacOSKeychainSecretStore
from darztech.store import Registry


class MemorySecretStore:
    def __init__(self):
        self.values = {}

    def set(self, account, secret):
        self.values[account] = bytes(secret)

    def get(self, account):
        return self.values.get(account)

    def delete(self, account):
        self.values.pop(account, None)


class IssuerKeyManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.registry = Registry(self.temp.name)
        self.registry.initialize(seed_demo=False)
        self.store = MemorySecretStore()
        self.manager = IssuerKeyManager(self.registry, self.store)

    def tearDown(self):
        self.temp.cleanup()

    def test_create_stores_secret_outside_registry_and_lists_metadata(self):
        record = self.manager.create("institution-a")
        self.assertEqual(record["status"], "ACTIVE")
        self.assertEqual(len(self.store.get("darz-auth:institution-a:" + record["key_id"])), 32)
        self.assertEqual(record["fingerprint"], hashlib.sha256(
            self.store.get("darz-auth:institution-a:" + record["key_id"])).hexdigest())
        self.assertEqual(self.manager.list_keys("institution-a"), [record])
        with self.assertRaises(ValueError):
            self.manager.create("institution-a")

    def test_rotation_retires_old_key_and_activates_new_key(self):
        old = self.manager.create("institution-a")
        new = self.manager.rotate("institution-a")
        self.assertNotEqual(old["key_id"], new["key_id"])
        self.assertEqual(new["status"], "ACTIVE")
        self.assertIsNone(self.store.get("darz-auth:institution-a:" + old["key_id"]))
        rows = self.manager.list_keys("institution-a")
        self.assertEqual([r["status"] for r in rows], ["ROTATED", "ACTIVE"])
        self.assertEqual(len(self.manager.active_keys()["institution-a"]), 32)

    def test_manager_signs_and_verifies_without_exporting_key_material(self):
        self.manager.create("institution-a")
        digest = hashlib.sha256(b"exact-args").hexdigest()
        credential = self.manager.issue_credential(
            "institution-a", "publish", digest,
            identity_authenticated=True, authority_verified=True,
            evidence_verified=True)
        result = self.manager.verify_and_consume(credential, "publish", digest)
        self.assertEqual(result["status"], "AUTHORIZED_FOR_EXACT_ACTION")
        self.assertNotIn("key", result)

    def test_revocation_deletes_secret_and_removes_trust(self):
        record = self.manager.create("institution-a")
        revoked = self.manager.revoke("institution-a", record["key_id"])
        self.assertEqual(revoked["status"], "REVOKED")
        self.assertIsNone(self.store.get("darz-auth:institution-a:" + record["key_id"]))
        self.assertEqual(self.manager.active_keys(), {})

    def test_missing_or_tampered_active_secret_holds(self):
        record = self.manager.create("institution-a")
        self.store.values["darz-auth:institution-a:" + record["key_id"]] = b"X" * 32
        with self.assertRaisesRegex(RuntimeError, "fingerprint"):
            self.manager.active_keys()
        self.assertEqual(self.manager.verify_and_consume({}, "publish", "0" * 64)["status"], "HOLD")

    def test_metadata_tampering_is_detected(self):
        self.manager.create("institution-a")
        with self.registry.connect() as db:
            db.execute("UPDATE authorization_issuer_keys SET status='REVOKED'")
        with self.assertRaisesRegex(RuntimeError, "audit events"):
            self.manager.list_keys()

    def test_registry_event_tampering_holds(self):
        self.manager.create("institution-a")
        with self.registry.connect() as db:
            db.execute("UPDATE events SET payload_json='{}' WHERE event_type='AUTHORIZATION_ISSUER_KEY_STATE_CHANGED'")
        self.assertEqual(self.manager.verify_and_consume({}, "publish", "0" * 64)["status"], "HOLD")

    def test_unknown_or_already_retired_key_cannot_be_revoked(self):
        record = self.manager.create("institution-a")
        self.manager.revoke("institution-a", record["key_id"])
        with self.assertRaises(ValueError):
            self.manager.revoke("institution-a", record["key_id"])

    def test_keychain_backend_is_platform_guarded(self):
        # On macOS this confirms the real Security.framework adapter can load;
        # no real issuer secret is created or modified by this test.
        import sys
        if sys.platform == "darwin":
            backend = MacOSKeychainSecretStore()
            self.assertEqual(backend.SERVICE, "com.darz.technologies.execution-authorization")
        else:
            with self.assertRaisesRegex(RuntimeError, "only on macOS"):
                MacOSKeychainSecretStore()


if __name__ == "__main__":
    unittest.main()
