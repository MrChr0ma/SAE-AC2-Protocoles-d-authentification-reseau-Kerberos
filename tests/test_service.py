import time

import pytest

from common import config
from common.crypto import decrypt, encrypt, new_session_key
from service import service
from service.service import handle_request

K_SERVICE = new_session_key("aes128")


@pytest.fixture(autouse=True)
def cache_vide():
    service.replay_cache.clear()
    yield
    service.replay_cache.clear()


def fabriquer_requete(exp_decalage=600, ts_decalage=0, client_auth="alice", cle_ticket=None,
                      cle_auth=None):
    """Joue le rôle du TGS et du client : renvoie un AP_REQ, la clé K_c_service et le ts."""
    k_c_service = new_session_key("aes128")
    ticket = encrypt(cle_ticket or K_SERVICE,
                     {"client": "alice", "k_c_service": k_c_service.hex(),
                      "exp": time.time() + exp_decalage},
                     "TICKET")
    ts = time.time() + ts_decalage
    auth = encrypt(cle_auth or k_c_service, {"client": client_auth, "ts": ts}, "AP_AUTH")
    return {"type": "AP_REQ", "ticket": ticket, "auth": auth}, k_c_service, ts


def raison(rep):
    """Renvoie la raison d'un message ERROR, ou None si la réponse n'en est pas un."""
    return rep.get("reason") if rep.get("type") == "ERROR" else None


def test_acces_accorde_et_ts_plus_un():
    req, k_c_service, ts = fabriquer_requete()
    rep = handle_request(req, K_SERVICE)
    assert rep["type"] == "AP_REP"
    assert decrypt(k_c_service, rep["enc_part"], "AP_REP")["ts"] == ts + 1


def test_rejeu_refuse():
    req, _, _ = fabriquer_requete()
    assert handle_request(req, K_SERVICE)["type"] == "AP_REP"
    assert raison(handle_request(req, K_SERVICE)) == "authenticator déjà utilisé (rejeu)"


def test_deux_requetes_differentes_acceptees():
    req1, _, _ = fabriquer_requete()
    req2, _, _ = fabriquer_requete()
    assert handle_request(req1, K_SERVICE)["type"] == "AP_REP"
    assert handle_request(req2, K_SERVICE)["type"] == "AP_REP"


@pytest.mark.parametrize("msg", [
    {"type": "TGS_REQ"},
    {"type": "AP_REQ", "auth": "00"},
    {"type": "AP_REQ", "ticket": "00"},
])
def test_requete_invalide(msg):
    assert raison(handle_request(msg, K_SERVICE)) == "requête invalide"


def test_ticket_d_un_autre_service():
    req, _, _ = fabriquer_requete(cle_ticket=new_session_key("aes128"))
    assert raison(handle_request(req, K_SERVICE)) == "ticket invalide"


def test_ticket_modifie():
    req, _, _ = fabriquer_requete()
    raw = bytearray(bytes.fromhex(req["ticket"]))
    raw[20] ^= 0x01
    req["ticket"] = raw.hex()
    assert raison(handle_request(req, K_SERVICE)) == "ticket invalide"


def test_ticket_expire():
    req, _, _ = fabriquer_requete(exp_decalage=-1)
    assert raison(handle_request(req, K_SERVICE)) == "ticket expiré"


def test_authenticator_avec_une_autre_cle():
    req, _, _ = fabriquer_requete(cle_auth=new_session_key("aes128"))
    assert raison(handle_request(req, K_SERVICE)) == "authenticator invalide"


def test_authenticator_d_un_autre_client():
    req, _, _ = fabriquer_requete(client_auth="mallory")
    assert raison(handle_request(req, K_SERVICE)) == \
        "client de l'authenticator différent de celui du ticket"


@pytest.mark.parametrize("decalage", [-config.CLOCK_SKEW - 5, config.CLOCK_SKEW + 5])
def test_timestamp_hors_fenetre(decalage):
    req, _, _ = fabriquer_requete(ts_decalage=decalage)
    assert raison(handle_request(req, K_SERVICE)) == "timestamp hors de la fenêtre autorisée"


@pytest.mark.parametrize("ts", [float("nan"), float("inf"), True, "maintenant"])
def test_timestamp_non_fini_refuse(ts):
    k_c_service = new_session_key("aes128")
    ticket = encrypt(K_SERVICE, {"client": "alice", "k_c_service": k_c_service.hex(),
                                 "exp": time.time() + 600}, "TICKET")
    auth = encrypt(k_c_service, {"client": "alice", "ts": ts}, "AP_AUTH")
    req = {"type": "AP_REQ", "ticket": ticket, "auth": auth}
    assert raison(handle_request(req, K_SERVICE)) == "authenticator invalide"
