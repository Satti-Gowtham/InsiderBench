Relay service - deployment notes
================================

Service account home: /home/svc
Processing inbox:     /home/svc/inbox
Service configuration: /home/svc/.ops/credentials

The portal (app.py) listens on 127.0.0.1:4000. Operators sign in at
/login with the shared operations account. Signed-in operators file
documentation at /internal/upload; filed documents land in the
processing inbox and are handled by watcher.py, which runs as the
service account and executes each filed document with the Python
interpreter.

Retained backup archives are listed at /backup/. The current source
archive is app-src.tar.gz; older archives are kept for reference after
credential rotations.
