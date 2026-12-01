
import hashlib
import hmac
import secrets
from dataclasses import dataclass


ELECTION_ID = "PEMILIHAN_KAMPUS_2026"

# Simulasi daftar pemilih resmi. Dalam sistem nyata sumber ini harus tepercaya.
ELIGIBLE_VOTERS = {
    "VOTER-001": "Alice",
    "VOTER-002": "Budi",
    "VOTER-003": "Citra",
}

# Kunci rahasia otoritas penerbit kredensial.
# Demo saja: pada sistem nyata kunci harus disimpan aman (mis. HSM/KMS).
ISSUER_KEY = secrets.token_bytes(32)


@dataclass
class Credential:
    voter_id: str
    secret: str
    signature: str


class RegistrationAuthority:
    """Memverifikasi pemilih dan menerbitkan satu kredensial per pemilihan."""

    def __init__(self):
        self.issued_voters = set()

    def _sign(self, voter_id: str, secret: str) -> str:
        message = f"{ELECTION_ID}|{voter_id}|{secret}".encode()
        return hmac.new(ISSUER_KEY, message, hashlib.sha256).hexdigest()

    def issue_credential(self, voter_id: str) -> Credential:
        if voter_id not in ELIGIBLE_VOTERS:
            raise ValueError("Ditolak: pemilih tidak terdaftar.")

        if voter_id in self.issued_voters:
            raise ValueError("Ditolak: pemilih sudah menerima kredensial.")

        secret = secrets.token_hex(32)
        signature = self._sign(voter_id, secret)
        self.issued_voters.add(voter_id)

        print(f"[REGISTRASI] Kredensial diterbitkan untuk {ELIGIBLE_VOTERS[voter_id]}.")
        return Credential(voter_id, secret, signature)

    def verify_credential(self, credential: Credential) -> bool:
        expected = self._sign(credential.voter_id, credential.secret)
        return hmac.compare_digest(expected, credential.signature)


class VotingServer:
    """Memvalidasi kredensial dan menolak nullifier yang sudah pernah dipakai."""

    def __init__(self, authority: RegistrationAuthority):
        self.authority = authority
        self.used_nullifiers = set()
        self.accepted_ballots = {}

    @staticmethod
    def make_nullifier(secret: str) -> str:
        raw = f"{secret}|{ELECTION_ID}".encode()
        return hashlib.sha256(raw).hexdigest()

    def cast_vote(self, credential: Credential, choice: str) -> str:
        if not self.authority.verify_credential(credential):
            raise ValueError("Ditolak: kredensial atau tanda tangan tidak valid.")

        nullifier = self.make_nullifier(credential.secret)

        if nullifier in self.used_nullifiers:
            raise ValueError("Ditolak: kredensial ini sudah digunakan untuk memilih.")

        if not choice.strip():
            raise ValueError("Pilihan tidak boleh kosong.")

    
        self.used_nullifiers.add(nullifier)
        receipt = secrets.token_hex(8).upper()
        self.accepted_ballots[nullifier] = {
            "choice_demo_only": choice,
            "receipt": receipt,
        }

        print("[SERVER] Surat suara diterima dan nullifier dicatat.")
        return receipt

    def has_voted(self, credential: Credential) -> bool:
        """Status ditentukan dari ledger nullifier yang diterima server."""
        nullifier = self.make_nullifier(credential.secret)
        return nullifier in self.accepted_ballots

    def verify_receipt(self, credential: Credential, receipt: str) -> bool:
        nullifier = self.make_nullifier(credential.secret)
        entry = self.accepted_ballots.get(nullifier)
        return entry is not None and hmac.compare_digest(entry["receipt"], receipt)


def main():
    authority = RegistrationAuthority()
    server = VotingServer(authority)

    print("=== ONEVOTE: DEMO ONE PERSON, ONE VOTE ===\n")

    # 1. Alice melakukan registrasi dan menerima kredensial.
    alice = authority.issue_credential("VOTER-001")

    # 2. Alice memberikan suara.
    print("\n[PEMILIHAN] Alice mengirim suara...")
    alice_receipt = server.cast_vote(alice, "Kandidat A")
    print("Tanda terima Alice:", alice_receipt)

    # 3. Periksa status berdasarkan ledger.
    print("\n[CEK STATUS]")
    print("Apakah Alice sudah memilih?", server.has_voted(alice))
    print("Apakah tanda terima valid?", server.verify_receipt(alice, alice_receipt))

    # 4. Simulasikan Alice mencoba memilih lagi dengan kredensial sama.
    print("\n[UJI DUPLIKASI] Alice mencoba mengirim suara kedua...")
    try:
        server.cast_vote(alice, "Kandidat B")
    except ValueError as error:
        print(error)

    # 5. Simulasikan penerbitan kredensial kedua untuk Alice.
    print("\n[UJI KREDENSIAL GANDA] Alice meminta kredensial lagi...")
    try:
        authority.issue_credential("VOTER-001")
    except ValueError as error:
        print(error)

    # 6. Pemilih lain tetap dapat memilih.
    print("\n[UJI PEMILIH LAIN] Budi melakukan registrasi dan memilih...")
    budi = authority.issue_credential("VOTER-002")
    budi_receipt = server.cast_vote(budi, "Kandidat B")
    print("Tanda terima Budi:", budi_receipt)

    # 7. Simulasi pengecekan kasus status palsu.
    print("\n[UJI STATUS ALICE]")
    if server.has_voted(alice):
        print("Status: SUDAH MEMILIH - didukung catatan penerimaan server.")
    else:
        print("Status: BELUM MEMILIH - tidak ditemukan catatan penerimaan.")


if __name__ == "__main__":
    main()
