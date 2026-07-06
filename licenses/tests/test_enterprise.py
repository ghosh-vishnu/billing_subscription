from django.test import TestCase, Client as DjangoClient
from django.urls import reverse
from django.conf import settings
from .models import Client as Company, Plan
import json

class EnterpriseLicenseTests(TestCase):
    def setUp(self):
        self.client = DjangoClient()
        # create admin user
        from django.contrib.auth import get_user_model
        User = get_user_model()
        self.admin = User.objects.create_superuser(username='admin', email='admin@example.com', password='adminpass')
        # set header with basic auth by logging in via auth_login
        resp = self.client.post('/api/auth/login/', data=json.dumps({'email': 'admin@example.com', 'password': 'adminpass'}), content_type='application/json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.access = data.get('access')
        # create plan and company
        self.plan = Plan.objects.create(slug='enterprise', name='Enterprise', price_per_month=100)
        self.company = Company.objects.create(name='Acme', email='acme@example.com')

    def test_generate_enterprise_license(self):
        url = f'/api/companies/{self.company.id}/generate-license/'
        payload = {
            'plan_id': str(self.plan.id),
            'max_super_admins': 2,
            'max_company_admins': 5,
            'max_users': 50,
            'feature_access': {'statistical_software': ['stat', 'data']},
            'location_restriction': ['IN'],
            'concurrent_session_limit': 5,
            'expiry_days': 365,
        }
        resp = self.client.post(url, data=json.dumps(payload), content_type='application/json', HTTP_AUTHORIZATION=f'Bearer {self.access}')
        self.assertEqual(resp.status_code, 201)
        data = resp.json()
        self.assertIn('token', data)
*** End Patch