"""Automated tests for SecureFileWeb Final Edition."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from auth import hash_password, hash_security_answer, verify_password, verify_security_answer
from database import Database
from securefile.decryption import AuthenticationError, decrypt_bytes
from securefile.encryption import (
    build_decrypted_filename,
    build_encrypted_filename,
    encrypt_bytes,
)


class TestSecureFileWebFinal(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp_dir.name) / "test.db")

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_extension_preserving_filenames(self) -> None:
        self.assertEqual(build_encrypted_filename("photo.jpg"), "photo_encrypted.jpg")
        self.assertEqual(build_encrypted_filename("report.pdf"), "report_encrypted.pdf")
        self.assertEqual(build_encrypted_filename("notes.docx"), "notes_encrypted.docx")
        self.assertEqual(build_decrypted_filename("photo_encrypted.jpg"), "photo.jpg")
        self.assertEqual(build_decrypted_filename("report_encrypted.pdf"), "report.pdf")
        self.assertEqual(build_decrypted_filename("legacy.png.sfile"), "legacy.png")

    def test_security_question_hashing_and_reset_flow(self) -> None:
        pw_salt, pw_hash = hash_password("AdminPass!123")
        ans_salt, ans_hash = hash_security_answer("  Rawalpindi  ")
        admin = self.db.create_user(
            "admin",
            pw_salt,
            pw_hash,
            "What city were you born in?",
            ans_salt,
            ans_hash,
            role="admin",
        )
        self.assertTrue(verify_password("AdminPass!123", admin.salt, admin.password_hash))
        # Case-insensitive and whitespace-trimmed verification
        self.assertTrue(verify_security_answer("rawalpindi", admin.security_answer_salt, admin.security_answer_hash))
        self.assertFalse(verify_security_answer("Lahore", admin.security_answer_salt, admin.security_answer_hash))

        # Password reset simulation
        new_salt, new_hash = hash_password("NewAdminPass!456")
        self.db.update_password(admin.id, new_salt, new_hash)
        updated = self.db.get_user_by_id(admin.id)
        self.assertTrue(verify_password("NewAdminPass!456", updated.salt, updated.password_hash))
        self.assertFalse(verify_password("AdminPass!123", updated.salt, updated.password_hash))

    def test_admin_user_management(self) -> None:
        s1, h1 = hash_password("User1Pass!")
        a1, ah1 = hash_security_answer("Blue")
        u = self.db.create_user("alice", s1, h1, "Favorite color?", a1, ah1, role="user")
        self.assertEqual(len(self.db.list_users()), 1)

        self.db.rename_user(u.id, "alice_new")
        self.assertEqual(self.db.get_user_by_id(u.id).username, "alice_new")

        self.db.delete_user(u.id)
        self.assertEqual(len(self.db.list_users()), 0)

    def test_crypto_roundtrip_jpg_bytes(self) -> None:
        fake_jpg = b"\xff\xd8\xff\xe0JFIF_IMAGE_DATA_12345"
        ct = encrypt_bytes(fake_jpg, "ImgKey!2026")
        self.assertEqual(decrypt_bytes(ct, "ImgKey!2026"), fake_jpg)
        with self.assertRaises(AuthenticationError):
            decrypt_bytes(ct, "WrongKey")


if __name__ == "__main__":
    unittest.main()
