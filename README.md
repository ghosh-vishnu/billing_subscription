# 🔐 License Server (Server A)

A centralized License & Subscription Management System that serves as the administrative backend for managing software licenses. This server generates, manages, validates, and verifies license keys for client applications.

---

# 📋 Features

- ✅ Client Management – Create and manage client accounts
- ✅ Automatic License Key Generation – UUID-based unique license keys
- ✅ Django Admin Panel – Powerful admin interface with search, filters, and bulk actions
- ✅ License Verification API – REST API secured with HMAC authentication
- ✅ Rate Limiting – Protect against abuse (20 requests/minute per IP)
- ✅ Verification Logging – Track every license verification request
- ✅ HMAC-SHA256 Security – Secure request signing
- ✅ License Expiry Management – Automatic expiry tracking and renewal support

---

# 🚀 Getting Started

## 1. Install Requirements

```bash
cd Subscription
pip install -r requirements.txt
```

---

## 2. Configure Environment Variables

Copy the example environment file:

```bash
cp .env.example .env
```

Update the `.env` file:

```env
DEBUG=True
SECRET_KEY=your-unique-secret-key-here
ALLOWED_HOSTS=127.0.0.1,localhost

LICENSE_VERIFICATION_SECRET=your-shared-secret-for-hmac-signing

REDIS_URL=redis://localhost:6379/0
```

Generate a secure Django secret key:

```bash
python -c "from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())"
```

---

## 3. Run Database Migrations

```bash
python manage.py makemigrations
python manage.py migrate
```

---

## 4. Create an Administrator Account

```bash
python manage.py createsuperuser
```

---

## 5. Start the Development Server

```bash
python manage.py runserver 8000
```

The server will be available at:

```
http://127.0.0.1:8000
```

---

# 📡 API Endpoint

## Verify License

**POST**

```
/api/verify-license/
```

### Example Request

```bash
curl -X POST http://localhost:8000/api/verify-license/ \
-H "Content-Type: application/json" \
-H "X-Signature: <hmac-sha256-signature>" \
-d '{
  "license_key": "LIC-XXXXXXXXXXXXX",
  "domain": "example.com"
}'
```

---

### Successful Response

```json
{
  "valid": true,
  "reason": "License is valid and active",
  "plan": "pro",
  "expiry_date": "2025-12-31T23:59:59Z",
  "days_remaining": 365,
  "client_name": "Acme Corp"
}
```

---

### Failed Response

```json
{
  "valid": false,
  "reason": "License has expired"
}
```

---

# 🔐 Client-Side HMAC Request Signing

The Product Server (Server B) must generate an HMAC signature before sending a verification request.

```python
import hashlib
import hmac
import json

LICENSE_KEY = "LIC-XXXXXXXXXXXXX"
DOMAIN = "example.com"
SHARED_SECRET = "your-shared-secret-for-hmac-signing"

payload = {
    "license_key": LICENSE_KEY,
    "domain": DOMAIN
}

payload_str = json.dumps(
    payload,
    sort_keys=True,
    separators=(",", ":")
)

signature = hmac.new(
    SHARED_SECRET.encode(),
    payload_str.encode(),
    hashlib.sha256
).hexdigest()

headers = {
    "X-Signature": signature,
    "Content-Type": "application/json"
}
```

---

# 🛠 Django Admin

Login to:

```
http://127.0.0.1:8000/admin/
```

---

## Client Management

- Create clients
- Update client information
- Search by name or email
- Filter active/inactive clients

---

## License Management

- Automatically generated license keys
- Search by license key or client
- Filter by:
  - Active
  - Plan
  - Expiry Date

### Bulk Actions

- Extend licenses by 30 days
- Activate licenses
- Deactivate licenses

---

## Verification Logs

Track every verification attempt.

Search by:

- License Key
- IP Address

Filter by:

- Status
- Timestamp
- Domain

---

# 📊 Database Models

## Client

```python
id              UUID Primary Key
name            CharField
email           EmailField (Unique)
domain          CharField
is_active       BooleanField
created_at
updated_at
```

---

## License

```python
id              UUID Primary Key
license_key     Unique CharField
client          ForeignKey(Client)
plan            basic | pro | enterprise
is_active       BooleanField
expiry_date     DateTimeField
created_at
updated_at
```

### Helper Methods

```python
is_expired()

days_remaining()

extend_by_days(days)
```

---

## VerificationLog

```python
id              UUID Primary Key
license_key
domain
ip_address
status
reason
timestamp
```

Status values:

- success
- failed
- expired
- inactive
- domain_mismatch
- not_found

---

# 🔒 Security Features

- HMAC-SHA256 request authentication
- Rate limiting (20 requests/minute/IP)
- Environment-based secret management
- Domain locking support
- Complete verification logging
- UUID-based license keys

---

# 🐳 Docker (Optional)

```bash
docker-compose up
```

Server Port:

```
8000
```

---

# 🚀 Production Checklist

- [ ] Set `DEBUG=False`
- [ ] Generate a strong `SECRET_KEY`
- [ ] Configure `ALLOWED_HOSTS`
- [ ] Enable HTTPS (SSL)
- [ ] Switch to PostgreSQL
- [ ] Configure production Redis
- [ ] Configure email notifications
- [ ] Enable file-based logging
- [ ] Configure backups
- [ ] Add monitoring

---

# 🐞 Troubleshooting

### SECRET_KEY Error

```
django.core.exceptions.ImproperlyConfigured:
The SECRET_KEY setting must not be empty
```

**Solution**

Configure `SECRET_KEY` inside the `.env` file.

---

### Redis Connection Error

```
redis.exceptions.ConnectionError
```

**Solution**

If Redis is unavailable, Django will automatically fall back to `LocMemCache`.

---

### Rate Limiting Not Working

Verify that **django-ratelimit** is properly installed and configured in your Django settings.

---

# 📄 Logs

Application logs are stored in:

```
logs/license_server.log
```

---

# 📌 Next Step

Continue with the Product Server setup.

➡️ **Product Server (Server B)**

```
../Product/README.md
```

---