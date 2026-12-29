import unittest

from lighthaus import crypto
from lighthaus.store import MAX_PAIRING_FAILED_ATTEMPTS
from lighthaus.timestamps import format_timestamp, parse_timestamp, utcnow

from tests.helpers import ServerTestCase


def bearer_digest(bearer: str) -> str:
    return crypto.device_bearer_digest(bearer)


class PairingCreateTests(ServerTestCase):
    def _create(self, label="Light Phone III", digest=None):
        bearer = crypto.generate_device_bearer()
        body = {
            "deviceLabel": label,
            "deviceBearerDigest": digest or bearer_digest(bearer),
        }
        status, headers, payload = self.request_json(
            "POST", "/api/lightious/v1/pairings", body=body
        )
        return status, headers, payload, bearer

    def test_create_pairing_happy_path(self) -> None:
        status, headers, payload, bearer = self._create("  Light   Phone\nIII  ")
        self.assertEqual(status, 201)
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertRegex(payload["pairingId"], r"^[0-9a-f]{32}$")
        self.assertRegex(payload["userCode"], r"^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$")
        self.assertRegex(payload["pollSecret"], r"^lpt_poll_[A-Za-z0-9_-]{43}$")
        self.assertEqual(payload["verificationUrl"], "https://lighthaus.example.test/lightious/pair")
        expires = parse_timestamp(payload["expiresAt"])
        delta = (expires - utcnow()).total_seconds()
        self.assertGreater(delta, 500)
        self.assertLessEqual(delta, 601)
        self.assertEqual(
            set(payload),
            {"pairingId", "userCode", "pollSecret", "verificationUrl", "expiresAt"},
        )

        with self.database.session() as connection:
            row = connection.execute(
                "SELECT * FROM lightious_pairings WHERE id = ?", (payload["pairingId"],)
            ).fetchone()
            all_rows = [dict(r) for r in connection.execute("SELECT * FROM lightious_pairings")]
        self.assertEqual(row["state"], "created")
        self.assertEqual(row["device_label"], "Light Phone III")
        self.assertEqual(row["device_bearer_digest"], bearer_digest(bearer))
        self.assertEqual(row["failed_attempts"], 0)
        self.assertEqual(row["claimed_profile_id"], None)
        self.assertEqual(row["claimed_at"], None)
        # Plaintext secrets are never stored.
        stored = " ".join(str(value) for value in dict(row).values())
        self.assertNotIn(payload["pollSecret"], stored)
        self.assertNotIn(payload["userCode"].replace("-", ""), stored)
        self.assertEqual(len(all_rows), 1)

    def test_create_pairing_rejects_bad_bodies(self) -> None:
        valid_digest = bearer_digest(crypto.generate_device_bearer())
        cases = [
            (b"", "Invalid JSON body."),
            (b"not json", "Invalid JSON body."),
            (b"[]", "Invalid JSON body."),
            (b"null", "Invalid JSON body."),
        ]
        for body, message in cases:
            status, _, payload = self.request_json(
                "POST", "/api/lightious/v1/pairings", body=body
            )
            self.assertEqual(status, 400, body)
            self.assertEqual(payload, {"error": message})

        label_cases = [
            ({"deviceBearerDigest": valid_digest}, "Device label must be between 1 and 64 bytes."),
            ({"deviceLabel": "   ", "deviceBearerDigest": valid_digest}, "Device label must be between 1 and 64 bytes."),
            ({"deviceLabel": "x" * 65, "deviceBearerDigest": valid_digest}, "Device label must be between 1 and 64 bytes."),
            ({"deviceLabel": "ok", "deviceBearerDigest": "0" * 63}, "Invalid device credential digest."),
            ({"deviceLabel": "ok", "deviceBearerDigest": "A" * 64}, "Invalid device credential digest."),
            ({"deviceLabel": "ok", "deviceBearerDigest": valid_digest.upper()}, "Invalid device credential digest."),
            ({"deviceLabel": "ok", "deviceBearerDigest": 123}, "Invalid device credential digest."),
            ({"deviceLabel": 123, "deviceBearerDigest": valid_digest}, "Device label must be between 1 and 64 bytes."),
            ({"deviceLabel": "ok"}, "Invalid device credential digest."),
        ]
        for case, message in label_cases:
            status, _, payload = self.request_json(
                "POST", "/api/lightious/v1/pairings", body=case
            )
            self.assertEqual(status, 400, case)
            self.assertEqual(payload, {"error": message}, case)

    def test_create_pairing_rejects_oversized_body(self) -> None:
        body = b'{"deviceLabel": "' + b"x" * 5000 + b'"}'
        status, _, payload = self.request_json(
            "POST", "/api/lightious/v1/pairings", body=body
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload, {"error": "Invalid JSON body."})

    def test_pairing_ids_are_unique(self) -> None:
        first = self._create()[2]
        second = self._create()[2]
        self.assertNotEqual(first["pairingId"], second["pairingId"])
        self.assertNotEqual(first["pollSecret"], second["pollSecret"])
        self.assertNotEqual(first["userCode"], second["userCode"])


class PairingLifecycleTests(ServerTestCase):
    def _new_pairing(self, label="Phone"):
        bearer = crypto.generate_device_bearer()
        status, _, payload = self.request_json(
            "POST",
            "/api/lightious/v1/pairings",
            body={
                "deviceLabel": label,
                "deviceBearerDigest": bearer_digest(bearer),
            },
        )
        self.assertEqual(status, 201)
        return payload, bearer

    def _claim(self, pairing_id, account_label="gav@example.com"):
        now = utcnow()
        with self.database.session() as connection:
            row = connection.execute(
                "SELECT user_code_digest FROM lightious_pairings WHERE id = ?",
                (pairing_id,),
            ).fetchone()
        pairing = self.store.claim_pairing(
            row["user_code_digest"], account_label, "p" + "1" * 31, now
        )
        self.assertIsNotNone(pairing)
        return pairing

    def _poll(self, pairing_id, poll_secret):
        return self.request_json(
            "GET",
            f"/api/lightious/v1/pairings/{pairing_id}",
            headers={"Authorization": f"Bearer {poll_secret}"},
        )

    def _activate(self, pairing_id, poll_secret):
        return self.request_json(
            "POST",
            f"/api/lightious/v1/pairings/{pairing_id}/activate",
            headers={"Authorization": f"Bearer {poll_secret}"},
            body={},
        )

    def test_poll_and_activate_happy_path(self) -> None:
        pairing, bearer = self._new_pairing("Desk phone")
        pairing_id = pairing["pairingId"]
        secret = pairing["pollSecret"]

        status, _, payload = self._poll(pairing_id, secret)
        self.assertEqual(status, 200)
        self.assertEqual(
            payload,
            {
                "state": "pending",
                "deviceLabel": "Desk phone",
                "expiresAt": pairing["expiresAt"],
            },
        )

        # Activation before approval is refused.
        status, _, payload = self._activate(pairing_id, secret)
        self.assertEqual(status, 409)
        self.assertEqual(payload, {"error": "Pairing is not approved or has expired."})

        # Operator claims the pairing in the companion.
        self._claim(pairing_id)

        status, _, payload = self._poll(pairing_id, secret)
        self.assertEqual(status, 200)
        self.assertEqual(payload["state"], "claimed")
        self.assertEqual(payload["deviceLabel"], "Desk phone")
        self.assertEqual(payload["account"], "ga…@example.com")
        self.assertEqual(payload["expiresAt"], pairing["expiresAt"])
        self.assertNotIn("ga", payload.keys())

        status, _, payload = self._activate(pairing_id, secret)
        self.assertEqual(status, 200)
        self.assertRegex(payload["deviceId"], r"^[0-9a-f]{32}$")
        self.assertEqual(payload["account"], "ga…@example.com")
        self.assertEqual(set(payload), {"deviceId", "account"})
        activation_payload = payload

        # Device row stores the pre-committed bearer digest, not the bearer.
        with self.database.session() as connection:
            device = connection.execute(
                "SELECT * FROM lightious_devices WHERE id = ?", (payload["deviceId"],)
            ).fetchone()
            pairing_row = connection.execute(
                "SELECT * FROM lightious_pairings WHERE id = ?", (pairing_id,)
            ).fetchone()
        self.assertEqual(device["bearer_digest"], bearer_digest(bearer))
        self.assertEqual(device["label"], "Desk phone")
        self.assertIsNone(device["revoked_at"])
        self.assertEqual(pairing_row["state"], "consumed")
        self.assertNotIn(bearer, str(dict(device)))

        # Poll after consumption reports consumed.
        status, _, payload = self._poll(pairing_id, secret)
        self.assertEqual(status, 200)
        self.assertEqual(payload["state"], "consumed")
        self.assertEqual(payload["account"], "ga…@example.com")

        # Activation retry after a lost response returns the same device.
        status, _, activated = self._activate(pairing_id, secret)
        self.assertEqual(status, 200)
        self.assertEqual(activated, activation_payload)

    def test_activate_twice_is_idempotent(self) -> None:
        pairing, _ = self._new_pairing()
        self._claim(pairing["pairingId"])
        _, _, first = self._activate(pairing["pairingId"], pairing["pollSecret"])
        _, _, second = self._activate(pairing["pairingId"], pairing["pollSecret"])
        self.assertEqual(first, second)
        with self.database.session() as connection:
            count = connection.execute("SELECT COUNT(*) FROM lightious_devices").fetchone()[0]
        self.assertEqual(count, 1)

    def test_pairing_poll_auth_failures(self) -> None:
        pairing, _ = self._new_pairing()
        path = f"/api/lightious/v1/pairings/{pairing['pairingId']}"

        for headers in (
            {},
            {"Authorization": "Bearer "},
            {"Authorization": f"Bearer {crypto.generate_poll_secret()}"},
            {"Authorization": f"Bearer {crypto.generate_device_bearer()}"},
            {"Authorization": "Basic abc"},
        ):
            status, _, payload = self.request_json("GET", path, headers=headers)
            if headers.get("Authorization", "").startswith("Bearer lpt_poll_"):
                self.assertEqual(status, 404, headers)
                self.assertEqual(payload, {"error": "Pairing not found."})
            else:
                self.assertEqual(status, 401, headers)
                self.assertEqual(payload, {"error": "Invalid pairing credential."})

        # Unknown pairing id with a valid poll secret.
        status, _, payload = self.request_json(
            "GET",
            "/api/lightious/v1/pairings/" + "0" * 32,
            headers={"Authorization": f"Bearer {pairing['pollSecret']}"},
        )
        self.assertEqual(status, 404)
        self.assertEqual(payload, {"error": "Pairing not found."})

    def test_activate_requires_valid_poll_credential(self) -> None:
        pairing, _ = self._new_pairing()
        self._claim(pairing["pairingId"])
        path = f"/api/lightious/v1/pairings/{pairing['pairingId']}/activate"

        status, _, payload = self.request_json("POST", path, body={})
        self.assertEqual(status, 401)
        self.assertEqual(payload, {"error": "Invalid pairing credential."})

        status, _, payload = self.request_json(
            "POST",
            path,
            headers={"Authorization": f"Bearer {crypto.generate_device_bearer()}"},
            body={},
        )
        self.assertEqual(status, 401)
        self.assertEqual(payload, {"error": "Invalid pairing credential."})

        # Wrong poll secret for an existing pairing refuses activation.
        status, _, payload = self.request_json(
            "POST",
            path,
            headers={"Authorization": f"Bearer {crypto.generate_poll_secret()}"},
            body={},
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload, {"error": "Pairing is not approved or has expired."})

    def test_expired_pairing_reports_expired_and_cannot_activate(self) -> None:
        pairing, bearer = self._new_pairing()
        pairing_id = pairing["pairingId"]
        secret = pairing["pollSecret"]
        past = format_timestamp(utcnow().replace(year=2020))
        with self.database.write() as connection:
            connection.execute(
                "UPDATE lightious_pairings SET expires_at = ? WHERE id = ?",
                (past, pairing_id),
            )

        status, _, payload = self._poll(pairing_id, secret)
        self.assertEqual(status, 200)
        self.assertEqual(payload["state"], "expired")

        status, _, payload = self._activate(pairing_id, secret)
        self.assertEqual(status, 409)
        self.assertEqual(payload, {"error": "Pairing is not approved or has expired."})

        # Even if claimed before expiry, an expired pairing cannot activate.
        with self.database.write() as connection:
            connection.execute(
                "DELETE FROM lightious_pairings WHERE id = ?", (pairing_id,)
            )
        pairing2, _ = self._new_pairing()
        self._claim(pairing2["pairingId"])
        with self.database.write() as connection:
            connection.execute(
                "UPDATE lightious_pairings SET expires_at = ? WHERE id = ?",
                (past, pairing2["pairingId"]),
            )
        status, _, payload = self._poll(pairing2["pairingId"], pairing2["pollSecret"])
        self.assertEqual(payload["state"], "expired")
        status, _, payload = self._activate(pairing2["pairingId"], pairing2["pollSecret"])
        self.assertEqual(status, 409)

    def test_create_deletes_expired_pairings_but_keeps_consumed(self) -> None:
        pairing, _ = self._new_pairing()
        consumed = self._new_pairing()[0]
        self._claim(consumed["pairingId"])
        self._activate(consumed["pairingId"], consumed["pollSecret"])
        past = format_timestamp(utcnow().replace(year=2020))
        with self.database.write() as connection:
            connection.execute(
                "UPDATE lightious_pairings SET expires_at = ? WHERE id = ?",
                (past, pairing["pairingId"]),
            )
            connection.execute(
                "UPDATE lightious_pairings SET expires_at = ? WHERE id = ?",
                (past, consumed["pairingId"]),
            )
        self._new_pairing()
        with self.database.session() as connection:
            remaining = {
                row["id"]: row["state"]
                for row in connection.execute("SELECT id, state FROM lightious_pairings")
            }
        self.assertNotIn(pairing["pairingId"], remaining)
        self.assertEqual(remaining[consumed["pairingId"]], "consumed")

    def test_failed_attempt_limit_rejects_pairing(self) -> None:
        pairing, _ = self._new_pairing()
        pairing_id = pairing["pairingId"]
        self._claim(pairing_id)

        wrong = crypto.generate_poll_secret()
        for attempt in range(1, MAX_PAIRING_FAILED_ATTEMPTS):
            status, _, payload = self._poll(pairing_id, wrong)
            self.assertEqual(status, 404)
            with self.database.session() as connection:
                row = connection.execute(
                    "SELECT state, failed_attempts FROM lightious_pairings WHERE id = ?",
                    (pairing_id,),
                ).fetchone()
            self.assertEqual(row["failed_attempts"], attempt)
            self.assertEqual(row["state"], "claimed")

        status, _, payload = self._poll(pairing_id, wrong)
        self.assertEqual(status, 404)
        with self.database.session() as connection:
            row = connection.execute(
                "SELECT state, failed_attempts FROM lightious_pairings WHERE id = ?",
                (pairing_id,),
            ).fetchone()
        self.assertEqual(row["failed_attempts"], MAX_PAIRING_FAILED_ATTEMPTS)
        self.assertEqual(row["state"], "rejected")

        # Once rejected, correct credentials only report rejected, never claimed,
        # and activation is refused.
        status, _, payload = self._poll(pairing_id, pairing["pollSecret"])
        self.assertEqual(status, 200)
        self.assertEqual(payload["state"], "rejected")
        status, _, payload = self._activate(pairing_id, pairing["pollSecret"])
        self.assertEqual(status, 409)
        self.assertEqual(payload, {"error": "Pairing is not approved or has expired."})

    def test_activate_failures_count_towards_limit(self) -> None:
        pairing, _ = self._new_pairing()
        pairing_id = pairing["pairingId"]
        self._claim(pairing_id)
        wrong = crypto.generate_poll_secret()
        for _ in range(MAX_PAIRING_FAILED_ATTEMPTS):
            status, _, _ = self._activate(pairing_id, wrong)
            self.assertEqual(status, 409)
        with self.database.session() as connection:
            state = connection.execute(
                "SELECT state FROM lightious_pairings WHERE id = ?", (pairing_id,)
            ).fetchone()["state"]
        self.assertEqual(state, "rejected")

    def test_rejected_pairing_cannot_be_claimed(self) -> None:
        pairing, _ = self._new_pairing()
        pairing_id = pairing["pairingId"]
        with self.database.write() as connection:
            connection.execute(
                "UPDATE lightious_pairings SET state = 'rejected', failed_attempts = 5 WHERE id = ?",
                (pairing_id,),
            )
        with self.database.session() as connection:
            digest = connection.execute(
                "SELECT user_code_digest FROM lightious_pairings WHERE id = ?", (pairing_id,)
            ).fetchone()["user_code_digest"]
        self.assertIsNone(
            self.store.claim_pairing(digest, "gav@example.com", "p" + "9" * 31, utcnow())
        )

    def test_claim_creates_profile_for_account_label(self) -> None:
        pairing, _ = self._new_pairing()
        self._claim(pairing["pairingId"], "Lightious")
        with self.database.session() as connection:
            profile = connection.execute(
                "SELECT * FROM lightious_profiles WHERE account_label = 'Lightious'"
            ).fetchone()
        self.assertIsNotNone(profile)
        self.assertEqual(profile["mode"], "focused")
        self.assertEqual(profile["channel_feed_limit"], 3)
        self.assertEqual(profile["hide_watched"], 1)
        self.assertEqual(profile["revision"], 0)

        # A second claim for the same account reuses the same profile row.
        second, _ = self._new_pairing()
        self._claim(second["pairingId"], "Lightious")
        with self.database.session() as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM lightious_profiles"
            ).fetchone()[0]
        self.assertEqual(count, 1)


if __name__ == "__main__":
    unittest.main()
