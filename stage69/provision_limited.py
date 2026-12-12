"""Executed inside disposable NetBox container's manage.py shell via exec(open())."""
import os
from django.contrib.auth import get_user_model
from users.models import Token
key = os.environ.get('EX69_LIMITED_TOKEN')
if not key or len(key) != 40: raise RuntimeError('EX69_LIMITED_TOKEN_MISSING')
U = get_user_model()
u, created = U.objects.get_or_create(username='exchange69_limited')
u.is_active = True
u.is_staff = False
u.is_superuser = False
u.set_unusable_password()
u.save()
Token.objects.filter(user=u).delete()
Token.objects.create(user=u, key=key, write_enabled=True)
print('EX69_LIMITED_PRINCIPAL_CONFIGURED')
