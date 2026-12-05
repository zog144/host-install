"""Fixed settings for disposable archive file recovery; no database work."""

SECRET_KEY = "disposable-archive-recovery-fixture-only"
INSTALLED_APPS = ["zog.archive_mirror"]
DATABASES = {"default": {"ENGINE": "django.db.backends.dummy"}}
USE_TZ = True
