import threading
import time

from common import config
from common.crypto import DecryptError, decrypt, encrypt
from common.net import error, serve  

NAME = "SERVICE"
SERVICE_NAME = config.DEFAULT_SERVICE


replay_cache = {}
cache_lock = threading.Lock()


def handle_request(msg: dict, k_service: bytes) -> dict:
    
    if (not isinstance(msg, dict)
            or msg.get("type") != "AP_REQ"
            or "ticket" not in msg
            or "auth" not in msg):
        return error("requête invalide")

    
    try:
        
        try:
            ticket = decrypt(k_service, msg["ticket"], "TICKET")
        except DecryptError:
            return error("ticket invalide")
        k_c_service = bytes.fromhex(ticket["k_c_service"])

  
        if not time.time() < ticket["exp"]:
            return error("ticket expiré")


        try:
            auth = decrypt(k_c_service, msg["auth"], "AP_AUTH")
        except DecryptError:
            return error("authenticator invalide")


        if auth["client"] != ticket["client"]:
            return error("client de l'authenticator différent de celui du ticket")


        now = time.time()
        if abs(now - auth["ts"]) > config.CLOCK_SKEW:
            return error("timestamp hors de la fenêtre autorisée")


        cle = (auth["client"], auth["ts"])
        with cache_lock:
            for c in [c for c, oubli in replay_cache.items() if oubli <= now]:
                del replay_cache[c]

            if cle in replay_cache:
                return error("authenticator déjà utilisé (rejeu)")


            replay_cache[cle] = auth["ts"] + 2 * config.CLOCK_SKEW


        enc_part = encrypt(k_c_service, {"ts": auth["ts"] + 1}, "AP_REP")

    except (KeyError, TypeError, ValueError):
        return error("requête invalide")


    print(f"accès accordé à {ticket['client']}")
    return {"type": "AP_REP", "enc_part": enc_part}


def main() -> None:
    k_service = config.load_keys()[SERVICE_NAME]
    serve(config.HOST, config.SERVICE_PORT, lambda msg: handle_request(msg, k_service), NAME)


if __name__ == "__main__":
    main()
