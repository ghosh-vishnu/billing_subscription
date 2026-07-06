# 🔐 License Server (Server A)

License/Subscription management system का admin backend. यह server license keys generate करता है, manage करता है, और clients को verify करता है।

## 📋 विशेषताएं (Features)

✅ **Client Management** - Clients को create और manage करो  
✅ **License Key Generation** - Unique UUID-based license keys auto-generate होते हैं  
✅ **Django Admin Panel** - Full-featured admin with search, filters, bulk actions  
✅ **REST API Verification** - HMAC-signed requests से license verify करो  
✅ **Rate Limiting** - DDoS protection के लिए rate limiting (20 req/min per IP)  
✅ **Verification Logging** - हर verification attempt का log रहता है  
✅ **Security** - HMAC-SHA256 based request signing  
✅ **Expiry Management** - License expiry tracking और renewal  

## 🚀 शुरुआत करने के लिए (Setup)

### 1. **Requirements Install करो**

```bash
cd Subscrption
pip install -r requirements.txt
```

### 2. **.env File Setup करो**

`.env.example` को `.env` बनाओ और values update करो:

```bash
cp .env.example .env
```

`.env` में update करो:
```env
DEBUG=True
SECRET_KEY=your-unique-secret-key-here  # `python -c 'from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())'` चलाओ
ALLOWED_HOSTS=127.0.0.1,localhost
LICENSE_VERIFICATION_SECRET=your-shared-secret-for-hmac-signing
REDIS_URL=redis://localhost:6379/0
```

### 3. **Database Migrations**

```bash
python manage.py makemigrations
python manage.py migrate
```

### 4. **Superuser Create करो** (Admin access के लिए)

```bash
python manage.py createsuperuser
```

### 5. **Server शुरू करो**

```bash
python manage.py runserver 8000
```

Server यहाँ चलेगा: `http://127.0.0.1:8000`

## 📡 API Endpoint

### POST `/api/verify-license/`

License को verify करने के लिए endpoint।

**Request Format:**
```bash
curl -X POST http://localhost:8000/api/verify-license/ \
  -H "Content-Type: application/json" \
  -H "X-Signature: <hmac-sha256-signature>" \
  -d '{
    "license_key": "LIC-XXXXXXXXXXXXX",
    "domain": "example.com"
  }'
```

**Response (Success):**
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

**Response (Failure):**
```json
{
  "valid": false,
  "reason": "License has expired"
}
```

## 🔐 HMAC Signing कैसे करें (Client Side)

Product Server (Server B) को request भेजते समय HMAC signature add करना चाहिए:

```python
import hmac
import hashlib
import json

LICENSE_KEY = "LIC-XXXXXXXXXXXXX"
DOMAIN = "example.com"
SHARED_SECRET = "your-shared-secret-for-hmac-signing"

# Payload
payload = {
    "license_key": LICENSE_KEY,
    "domain": DOMAIN
}

# Signature generate करो
payload_str = json.dumps(payload, sort_keys=True, separators=(',', ':'))
signature = hmac.new(
    SHARED_SECRET.encode('utf-8'),
    payload_str.encode('utf-8'),
    hashlib.sha256
).hexdigest()

# अब signature को X-Signature header में भेज दो
headers = {
    "X-Signature": signature,
    "Content-Type": "application/json"
}

# Request भेज दो...
```

## 🧪 Admin Panel

Admin panel पर login करो: `http://127.0.0.1:8000/admin/`

### Client Management
- Clients create करो (name, email, domain)
- Clients को search करो email या name से
- Clients को filter करो is_active status से

### License Management
- License keys auto-generate होती हैं
- Filter करो: `is_active`, `plan`, `expiry_date`
- Search करो: `license_key`, `client name`
- **Bulk Actions:**
  - ✅ Extend license by 30 days
  - ✅ Mark as inactive
  - ✅ Mark as active

### Verification Logs
- सभी verification attempts का log देखो
- Filter करो: `status`, `timestamp`, `domain`
- Search करो: `license_key`, `ip_address`

## 📊 Database Models

### Client Model
```python
- id (UUID Primary Key)
- name (CharField)
- email (EmailField - Unique)
- domain (CharField - Optional)
- is_active (BooleanField)
- created_at, updated_at (Timestamps)
```

### License Model
```python
- id (UUID Primary Key)
- license_key (CharField - Unique, Auto-generated)
- client (ForeignKey to Client)
- plan (Choices: basic, pro, enterprise)
- is_active (BooleanField)
- expiry_date (DateTimeField)
- created_at, updated_at (Timestamps)

Methods:
- is_expired: bool - Check if expired
- days_remaining: int - Days left
- extend_by_days(days): void - Extend license
```

### VerificationLog Model
```python
- id (UUID Primary Key)
- license_key (CharField)
- domain (CharField)
- ip_address (GenericIPAddressField)
- status (Choices: success, failed, expired, inactive, domain_mismatch, not_found)
- reason (TextField)
- timestamp (DateTimeField)
```

## 🔒 Security Features

1. **HMAC-SHA256 Signing** - Requests को verify करने के लिए
2. **Rate Limiting** - 20 requests per minute per IP
3. **Secret Key Management** - Environment variables से SECRET_KEY
4. **Domain Locking** - Specific domain के लिए license lock कर सकते हो
5. **Verification Logging** - सभी attempts track होते हैं

## 🚢 Docker के साथ चलाना (Optional)

```bash
# dockerfile create करना होगा (अगली step में)
docker-compose up
```

Server Port: **8000**

## 📝 Production Ready करने के लिए

- [ ] DEBUG = False set करो
- [ ] SECRET_KEY को strong बनाओ
- [ ] ALLOWED_HOSTS को सही configure करो
- [ ] HTTPS enable करो (SSL certificates)
- [ ] Database को PostgreSQL में switch करो
- [ ] Redis को production instance में point करो
- [ ] Email notifications setup करो
- [ ] Logging को file में save करो

## 🐛 Troubleshooting

**Q: "django.core.exceptions.ImproperlyConfigured: The SECRET_KEY setting must not be empty"**  
A: .env file में SECRET_KEY set करो

**Q: "redis.exceptions.ConnectionError"**  
A: Redis locally install न हो? ठीक है, Django LocMemCache use कर लेगा

**Q: Rate limiting काम नहीं कर रही?**  
A: Django-ratelimit को properly configure करो settings में

## 📧 Support

किसी भी issue के लिए logs देखो:
```
logs/license_server.log
```

---

**Next Step:** Product Server (Server B) को setup करो! 👉 [Product Server README](../Product/README.md)
