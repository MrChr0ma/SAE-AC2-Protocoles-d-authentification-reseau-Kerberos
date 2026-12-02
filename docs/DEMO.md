# Démo à la main

La démo se fait avec quatre terminaux ouverts à la racine du dépôt : l'AS, le TGS, le service et le client. Les commandes ci-dessous sont pour Windows (PowerShell) ; sous Linux ou macOS, remplacer `.venv\Scripts\Activate.ps1` par `source .venv/bin/activate`.

## Préparation (une seule fois)

```powershell
python --version                      # 3.10 ou plus
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest                      # 70 tests doivent passer
python scripts/init_keys.py --password motdepasse
```

Si PowerShell refuse d'activer le venv (« l'exécution de scripts est désactivée ») :

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## Les quatre terminaux

Dans Windows Terminal, `Alt+Maj+D` coupe l'onglet en deux : on obtient vite quatre volets côte à côte. Dans chaque volet, aller à la racine du dépôt et activer le venv (`.venv\Scripts\Activate.ps1`), puis lancer :

| Volet | Commande | On doit voir |
| --- | --- | --- |
| 1 | `python -m as_server.as_server` | `[AS] en écoute sur 127.0.0.1:8800` |
| 2 | `python -m tgs_server.tgs_server` | `[TGS] en écoute sur 127.0.0.1:8801` |
| 3 | `python -m service.service` | `[SERVICE] en écoute sur 127.0.0.1:8802` |
| 4 | le client, voir ci-dessous | |

## Scénarios

1. Bon mot de passe :

   ```powershell
   python -m client.client --password motdepasse
   ```

   Le client affiche le TGT, le ticket, puis `authentification mutuelle réussie, accès au service 'mail'`. L'AS, le TGS et le service affichent chacun leur ligne (`AS_REP envoyé`, `ticket délivré`, `accès accordé à alice`).

2. Mauvais mot de passe :

   ```powershell
   python -m client.client --password mauvais
   ```

   Le client affiche `mot de passe incorrect` : l'AS a répondu, mais la réponse ne s'ouvre pas avec la clé tirée du mauvais mot de passe.

3. Mot de passe saisi au clavier (il ne s'affiche pas) :

   ```powershell
   python -m client.client
   ```

4. Les protections, par les tests :

   ```powershell
   python -m pytest -v tests/test_tgs_server.py tests/test_service.py
   ```

   On voit passer le rejeu refusé, le ticket modifié ou expiré, l'authenticator d'un autre client ou hors de la fenêtre de 5 minutes.

## En cas de problème

| Message | Cause | Solution |
| --- | --- | --- |
| `impossible de joindre l'AS` (ou le TGS, le service) | le serveur n'est pas lancé | lancer le volet correspondant |
| `ModuleNotFoundError: No module named 'common'` | lancé depuis le mauvais dossier ou sans `-m` | se placer à la racine du dépôt et utiliser `python -m ...` |
| `ModuleNotFoundError: No module named 'cryptography'` | venv non activé | `.venv\Scripts\Activate.ps1` |
| `mot de passe incorrect` avec le bon mot de passe | `keys.json` recréé avec un autre mot de passe, ou serveurs lancés avant `init_keys.py` | relancer `init_keys.py --password motdepasse`, puis redémarrer les trois serveurs |
| `Address already in use` / `[WinError 10048]` | un ancien serveur tourne encore | fermer l'ancien volet (`Ctrl+C`) |

Arrêter un serveur : `Ctrl+C` dans son volet.
