"""End-to-end test suite for VaultGuard."""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path

from vaultguard.config import VaultConfig
from vaultguard.crypto import (
    CryptoError,
    PasswordPolicy,
    decrypt_service_blob,
    encrypt_service_blob,
    estimate_entropy_bits,
    generate_strong_password,
    random_asterisk_mask,
)
from vaultguard.native_host import NativeHostHandler, read_native_message, write_native_message
from vaultguard.session import RateLimitError, SessionLockedError, VaultSession
from vaultguard.storage import AuthenticationError, VaultStorage, normalize_domain
from scripts.install_linux_app import install_linux_app, uninstall_linux_app


class TestCryptoAndMasking(unittest.TestCase):
    def test_strong_password_generator_meets_policy(self) -> None:
        policy = PasswordPolicy(length=24, exclude_ambiguous=True)
        pw = generate_strong_password(policy)
        self.assertEqual(len(pw), 24)
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(not c.isalnum() for c in pw))
        self.assertGreater(estimate_entropy_bits(pw), 100.0)

    def test_random_asterisk_mask_hides_length(self) -> None:
        masks = {random_asterisk_mask() for _ in range(30)}
        # Every mask consists strictly of asterisks within bounds
        for m in masks:
            self.assertTrue(set(m) == {"*"})
            self.assertGreaterEqual(len(m), 8)
            self.assertLessEqual(len(m), 20)
        # Should vary in length across multiple generations
        self.assertGreater(len(masks), 1)

    def test_service_aad_isolation_prevents_cross_service_transplant(self) -> None:
        blob = encrypt_service_blob(b'{"secret":"abc"}', "MasterPass123!", "github_11111111")
        # Decrypting with the correct service_id works
        pt = decrypt_service_blob(blob, "MasterPass123!", "github_11111111")
        self.assertEqual(pt, b'{"secret":"abc"}')
        # Attempting to decrypt under another service_id fails
        with self.assertRaises(CryptoError):
            decrypt_service_blob(blob, "MasterPass123!", "gmail_22222222")
        # Tampering with service_id field still fails AES-GCM AAD check
        tampered = dict(blob)
        tampered["service_id"] = "gmail_22222222"
        with self.assertRaises(CryptoError):
            decrypt_service_blob(tampered, "MasterPass123!", "gmail_22222222")


class TestIsolatedVaultStorage(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = VaultStorage(data_dir=Path(self.tmp.name))
        self.master = "CorrectHorseBattery99!"
        self.storage.initialize(self.master)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_per_service_files_and_permissions(self) -> None:
        gh_meta, _ = self.storage.add_credential(
            self.master,
            service_name="GitHub",
            username="alice",
            password="gh-super-secret-password",
            domains=["github.com"],
        )
        gm_meta, _ = self.storage.add_credential(
            self.master,
            service_name="Gmail",
            username="alice@gmail.com",
            password="gm-super-secret-password",
            domains=["mail.google.com", "google.com"],
        )
        self.assertNotEqual(gh_meta.vault_file, gm_meta.vault_file)

        gh_path = self.storage.vaults_dir / gh_meta.vault_file
        gm_path = self.storage.vaults_dir / gm_meta.vault_file
        self.assertTrue(gh_path.is_file())
        self.assertTrue(gm_path.is_file())

        # Verify 0600 permissions on isolated vault files
        self.assertEqual(stat.S_IMODE(os.stat(gh_path).st_mode), 0o600)

        # Plaintext secrets must never appear on disk
        self.assertNotIn("gh-super-secret-password", gh_path.read_text(encoding="utf-8"))
        self.assertNotIn("gh-super-secret-password", self.storage.index_file.read_text(encoding="utf-8"))

        # Domain lookup isolates strictly to matching service
        matches = self.storage.find_services_for_domain("https://gist.github.com/login")
        self.assertEqual([m.name for m in matches], ["GitHub"])

    def test_wrong_master_rejected(self) -> None:
        with self.assertRaises(AuthenticationError):
            self.storage.add_credential(
                "WrongMaster!",
                service_name="GitHub",
                username="alice",
                password="pw",
            )

    def test_locked_views_use_random_asterisks(self) -> None:
        self.storage.add_credential(
            self.master,
            service_name="Slack",
            username="alice",
            password="short",
            category="app",
        )
        views = self.storage.get_masked_views()
        self.assertEqual(len(views), 1)
        self.assertTrue(set(views[0].masked_password) == {"*"})
        self.assertGreaterEqual(len(views[0].masked_password), 8)


class TestSessionAndNativeHost(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = VaultStorage(data_dir=Path(self.tmp.name))
        self.master = "UltraStrongMaster#2026"
        self.storage.initialize(self.master)
        self.storage.add_credential(
            self.master,
            service_name="GitHub",
            username="dev@example.com",
            password="MyGitHubPassword!23",
            domains=["github.com"],
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_session_auto_locks_after_timeout(self) -> None:
        session = VaultSession(storage=self.storage, timeout_seconds=10)
        # Override internal timeout for fast unit test
        session.timeout_seconds = 1
        session.unlock(self.master)
        self.assertTrue(session.is_unlocked())
        time.sleep(1.1)
        self.assertFalse(session.is_unlocked())
        with self.assertRaises(SessionLockedError):
            svc = session.find_service("GitHub")
            assert svc is not None
            session.get_service_entries(svc.service_id)

    def test_native_host_protocol_and_workflow(self) -> None:
        # Test binary framing round-trip
        buf = io.BytesIO()
        write_native_message(buf, {"id": "1", "action": "status"})
        buf.seek(0)
        self.assertEqual(read_native_message(buf), {"id": "1", "action": "status"})

        session = VaultSession(storage=self.storage, timeout_seconds=120)
        handler = NativeHostHandler(session)

        # Locked list_for_domain returns masked asterisks without decrypting
        resp = handler.handle({"id": "2", "action": "list_for_domain", "url": "https://github.com/login"})
        self.assertTrue(resp["ok"])
        self.assertFalse(resp["data"]["unlocked"])
        self.assertEqual(len(resp["data"]["entries"]), 1)
        self.assertTrue(set(resp["data"]["entries"][0]["masked_password"]) == {"*"})

        # Locked get_credentials is rejected with LOCKED
        locked_resp = handler.handle({"id": "3", "action": "get_credentials", "url": "https://github.com/login"})
        self.assertFalse(locked_resp["ok"])
        self.assertEqual(locked_resp["code"], "LOCKED")

        # Unlock with master password
        unlock_resp = handler.handle({"id": "4", "action": "unlock", "master_password": self.master})
        self.assertTrue(unlock_resp["ok"])
        self.assertTrue(unlock_resp["data"]["unlocked"])

        # Now get_credentials returns plaintext for github.com only
        creds_resp = handler.handle({"id": "5", "action": "get_credentials", "url": "https://github.com/login"})
        self.assertTrue(creds_resp["ok"])
        self.assertEqual(creds_resp["data"]["credentials"][0]["password"], "MyGitHubPassword!23")

        # Lock immediately wipes session
        handler.handle({"id": "6", "action": "lock"})
        after_lock = handler.handle({"id": "7", "action": "get_credentials", "url": "https://github.com/login"})
        self.assertFalse(after_lock["ok"])
        self.assertEqual(after_lock["code"], "LOCKED")

        # check_login_exists works even while locked
        exists_resp = handler.handle(
            {"id": "8", "action": "check_login_exists", "url": "https://github.com/login", "username": "dev@example.com"}
        )
        self.assertTrue(exists_resp["ok"])
        self.assertTrue(exists_resp["data"]["exists"])

        new_site_resp = handler.handle(
            {"id": "9", "action": "check_login_exists", "url": "https://reddit.com/login", "username": "newuser"}
        )
        self.assertTrue(new_site_resp["ok"])
        self.assertFalse(new_site_resp["data"]["exists"])

        # Save while completely LOCKED (no master_password needed via X25519 public-key sealing!)
        save_resp = handler.handle(
            {
                "id": "10",
                "action": "add_credential",
                "url": "https://reddit.com/login",
                "service_name": "Reddit",
                "username": "newuser",
                "password": "RedditStrongPassword!99",
            }
        )
        self.assertTrue(save_resp["ok"])
        self.assertEqual(save_resp["data"]["service_name"], "Reddit")
        self.assertFalse(save_resp["data"]["unlocked"])
        self.assertTrue(save_resp["data"]["sealed"])

        # Plaintext must NEVER appear on disk in the sealed vault file
        reddit_vault = self.storage.vaults_dir / save_resp["data"]["vault_file"]
        self.assertNotIn("RedditStrongPassword!99", reddit_vault.read_text(encoding="utf-8"))

        # Retrieving/viewing still strictly requires Master Password!
        still_locked = handler.handle(
            {"id": "11", "action": "get_credentials", "url": "https://reddit.com/login"}
        )
        self.assertFalse(still_locked["ok"])
        self.assertEqual(still_locked["code"], "LOCKED")

        # Unlocking with Master Password unseals and retrieves the password cleanly
        handler.handle({"id": "12", "action": "unlock", "master_password": self.master})
        unsealed = handler.handle(
            {"id": "13", "action": "get_credentials", "url": "https://reddit.com/login"}
        )
        self.assertTrue(unsealed["ok"])
        self.assertEqual(unsealed["data"]["credentials"][0]["password"], "RedditStrongPassword!99")

    def test_normalize_domain(self) -> None:
        self.assertEqual(normalize_domain("https://www.GitHub.com:443/login"), "github.com")
        self.assertEqual(normalize_domain("sub.example.org/path"), "sub.example.org")

    def test_update_credential_and_domains(self) -> None:
        svc = self.storage.find_service("GitHub")
        assert svc is not None
        entries = self.storage.get_service_entries(self.master, svc.service_id)
        entry_id = entries[0].entry_id

        meta, updated = self.storage.update_credential(
            self.master,
            svc.service_id,
            entry_id,
            username="newdev@example.com",
            password="RotatedPassword!99",
            label="Work",
            notes="2FA enabled",
            domains=["github.com", "gist.github.com"],
        )
        self.assertEqual(updated.username, "newdev@example.com")
        self.assertEqual(updated.password, "RotatedPassword!99")
        self.assertEqual(updated.label, "Work")
        self.assertIn("gist.github.com", meta.domains)

        reloaded = self.storage.get_service_entries(self.master, svc.service_id)
        self.assertEqual(reloaded[0].password, "RotatedPassword!99")

    def test_change_master_password_rekeys_all_isolated_vaults(self) -> None:
        self.storage.add_credential(
            self.master,
            service_name="Gmail",
            username="dev@gmail.com",
            password="GmailPassword!45",
            domains=["mail.google.com"],
        )
        new_master = "BrandNewMasterPass#2027"
        rekeyed = self.storage.change_master_password(self.master, new_master)
        self.assertEqual(rekeyed, 2)

        # Old master password must no longer work
        self.assertFalse(self.storage.verify_master(self.master))
        self.assertTrue(self.storage.verify_master(new_master))

        # Every isolated vault decrypts cleanly with the new master password
        for svc in self.storage.list_services():
            entries = self.storage.get_service_entries(new_master, svc.service_id)
            self.assertEqual(len(entries), 1)
            with self.assertRaises(AuthenticationError):
                self.storage.get_service_entries(self.master, svc.service_id)

    def test_encrypted_backup_export_and_restore(self) -> None:
        self.storage.add_credential(
            self.master,
            service_name="Slack",
            username="dev@corp.io",
            password="SlackPassword!77",
            category="app",
        )
        backup_path = Path(self.tmp.name) / "test.vgbackup"
        count = self.storage.export_encrypted_backup(self.master, backup_path)
        self.assertEqual(count, 2)
        self.assertEqual(stat.S_IMODE(os.stat(backup_path).st_mode), 0o600)
        # Plaintext must never appear in encrypted backup
        raw_backup = backup_path.read_text(encoding="utf-8")
        self.assertNotIn("MyGitHubPassword!23", raw_backup)
        self.assertNotIn("SlackPassword!77", raw_backup)

        # Restore into a brand-new VaultStorage directory
        with tempfile.TemporaryDirectory() as restore_dir:
            restored_storage = VaultStorage(data_dir=Path(restore_dir))
            # Wrong backup password rejected
            with self.assertRaises(AuthenticationError):
                restored_storage.import_encrypted_backup(backup_path, "WrongBackupPassword!")

            svcs, entries = restored_storage.import_encrypted_backup(backup_path, self.master)
            self.assertEqual(svcs, 2)
            self.assertEqual(entries, 2)
            gh = restored_storage.find_service("GitHub")
            assert gh is not None
            gh_entries = restored_storage.get_service_entries(self.master, gh.service_id)
            self.assertEqual(gh_entries[0].password, "MyGitHubPassword!23")

    def test_rate_limiting_and_config_persistence(self) -> None:
        cfg = VaultConfig(
            auto_lock_seconds=90,
            clipboard_clear_seconds=15,
            clear_clipboard_on_lock=False,
            default_password_length=26,
            gen_exclude_ambiguous=True,
            mask_min_asterisks=10,
            mask_max_asterisks=24,
            max_failed_attempts=3,
        )
        cfg.save(self.storage.data_dir)
        loaded = VaultConfig.load(self.storage.data_dir)
        self.assertEqual(loaded.auto_lock_seconds, 90)
        self.assertEqual(loaded.clipboard_clear_seconds, 15)
        self.assertFalse(loaded.clear_clipboard_on_lock)
        self.assertEqual(loaded.default_password_length, 26)
        self.assertTrue(loaded.gen_exclude_ambiguous)
        self.assertEqual(loaded.mask_min_asterisks, 10)
        self.assertEqual(loaded.mask_max_asterisks, 24)

        from vaultguard.gui import guess_domain_from_title
        self.assertEqual(guess_domain_from_title("Gmail"), "mail.google.com")
        self.assertEqual(guess_domain_from_title("GitHub"), "github.com")
        self.assertEqual(guess_domain_from_title("My Custom App"), "mycustomapp.com")
        self.assertEqual(guess_domain_from_title("mybank.co.uk"), "mybank.co.uk")

        session = VaultSession(storage=self.storage)
        self.assertEqual(session.timeout_seconds, 90)

        # First 2 wrong attempts raise AuthenticationError
        with self.assertRaises(AuthenticationError):
            session.unlock("bad1")
        with self.assertRaises(AuthenticationError):
            session.unlock("bad2")
        # 3rd consecutive wrong attempt triggers RateLimitError
        with self.assertRaises(RateLimitError) as ctx:
            session.unlock("bad3")
        self.assertGreaterEqual(ctx.exception.wait_seconds, 2)
        # Subsequent attempt during cooldown is blocked immediately even with correct password
        with self.assertRaises(RateLimitError):
            session.unlock(self.master)

    def test_linux_launcher_install_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as fake_home:
            home = Path(fake_home)
            installed = install_linux_app(home_dir=home)
            self.assertTrue(installed["launcher"].is_file())
            self.assertTrue(installed["desktop"].is_file())
            self.assertTrue(installed["icon"].is_file())
            desktop_text = installed["desktop"].read_text(encoding="utf-8")
            self.assertIn("Name=AEGIS", desktop_text)
            self.assertIn("Categories=Utility;Security;", desktop_text)

            removed = uninstall_linux_app(home_dir=home)
            self.assertEqual(len(removed), 3)
            self.assertFalse(installed["launcher"].exists())


if __name__ == "__main__":
    unittest.main()
