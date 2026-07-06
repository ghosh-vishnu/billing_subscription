import uuid
from datetime import timedelta
from django.utils import timezone
from .models import Plan, License, SubscriptionAuditLog, Client


class AuditService:
    @staticmethod
    def log_action(admin_user, action, target_type, target_id, details=None):
        SubscriptionAuditLog.objects.create(
            admin_user=admin_user,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else '',
            details=details or {},
        )


class PlanService:
    @staticmethod
    def clone_plan(plan: Plan, name: str = None, slug: str = None) -> Plan:
        """Create a copy of an existing plan for rapid plan creation."""
        cloned = Plan.objects.create(
            name=name or f"{plan.name} Copy",
            slug=slug or f"{plan.slug}-copy-{uuid.uuid4().hex[:8]}",
            description=plan.description,
            price_per_month=plan.price_per_month,
            is_active=plan.is_active,
            feature_flags=plan.feature_flags or {},
            limits=plan.limits or {},
            module_access=plan.module_access or {},
        )
        return cloned


class LicenseService:
    """
    Effective values = license ke apne feature_flags/limits/module_access agar
    set hain, warna plan ke defaults par fallback. Yeh wahi logic hai jo
    VerifyLicenseView me already inline likha hua hai — yahan reusable bana diya.
    """

    @staticmethod
    def calculate_effective_limits(license_obj: License) -> dict:
        return license_obj.limits or (license_obj.plan.limits or {})

    @staticmethod
    def calculate_effective_modules(license_obj: License) -> dict:
        return license_obj.module_access or (license_obj.plan.module_access or {})

    @staticmethod
    def calculate_effective_features(license_obj: License) -> dict:
        return license_obj.feature_flags or (license_obj.plan.feature_flags or {})

    @staticmethod
    def get_effective_license_payload(license_obj: License) -> dict:
        return {
            'license_key': license_obj.license_key,
            'client_id': str(license_obj.client.id),
            'client_name': license_obj.client.name,
            'plan': {
                'id': str(license_obj.plan.id),
                'slug': license_obj.plan.slug,
                'name': license_obj.plan.name,
                'description': license_obj.plan.description,
                'price_per_month': str(license_obj.plan.price_per_month),
                'feature_flags': license_obj.plan.feature_flags or {},
                'limits': license_obj.plan.limits or {},
                'module_access': license_obj.plan.module_access or {},
            },
            'effective_feature_flags': LicenseService.calculate_effective_features(license_obj),
            'effective_limits': LicenseService.calculate_effective_limits(license_obj),
            'effective_module_access': LicenseService.calculate_effective_modules(license_obj),
            'is_active': license_obj.is_active,
            'is_suspended': license_obj.is_suspended,
            'suspension_reason': license_obj.suspension_reason,
            'expiry_date': license_obj.expiry_date.isoformat() if license_obj.expiry_date else None,
            'days_remaining': license_obj.days_remaining,
            'is_expired': license_obj.is_expired,
        }

    @staticmethod
    def create_license(
        client: Client,
        plan: Plan,
        expiry_date=None,
        duration_days=30,
        is_active=True,
        feature_flags=None,
        limits=None,
        module_access=None,
        auto_renew=True,
        renewal_cycle='monthly',
    ) -> License:
        """
        Naya license create karo. expiry_date pass na karo to duration_days
        se calculate ho jayega (default 30 din).
        """
        expiry_date = expiry_date or (timezone.now() + timedelta(days=duration_days))
        license_obj = License.objects.create(
            client=client,
            plan=plan,
            expiry_date=expiry_date,
            is_active=is_active,
            feature_flags=feature_flags or {},
            limits=limits or {},
            module_access=module_access or {},
            auto_renew=auto_renew,
            renewal_cycle=renewal_cycle,
        )
        return license_obj


class VerificationService:
    @staticmethod
    def build_response(license_obj: License) -> dict:
        return {
            'valid': True,
            'reason': 'License is valid and active',
            'client': {
                'id': str(license_obj.client.id),
                'name': license_obj.client.name,
                'email': license_obj.client.email,
                'is_active': license_obj.client.is_active,
                'domain': license_obj.client.domain,
            },
            'plan': {
                'id': str(license_obj.plan.id),
                'slug': license_obj.plan.slug,
                'name': license_obj.plan.name,
                'description': license_obj.plan.description,
                'price_per_month': str(license_obj.plan.price_per_month),
            },
            'expiry_date': license_obj.expiry_date.isoformat() if license_obj.expiry_date else None,
            'days_remaining': license_obj.days_remaining,
            'is_active': license_obj.is_active,
            'is_suspended': license_obj.is_suspended,
            'effective_feature_flags': LicenseService.calculate_effective_features(license_obj),
            'effective_limits': LicenseService.calculate_effective_limits(license_obj),
            'effective_module_access': LicenseService.calculate_effective_modules(license_obj),
            'auto_renew': license_obj.auto_renew,
            'renewal_cycle': license_obj.renewal_cycle,
        }