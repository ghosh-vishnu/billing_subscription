import logging
from datetime import timedelta
from datetime import datetime as _dt
from django.core.exceptions import ValidationError as DjangoValidationError
from django.utils import timezone
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_exempt
from django.http import JsonResponse
from django.contrib.auth import authenticate, login
from django_ratelimit.decorators import ratelimit
from rest_framework.views import APIView
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAdminUser
from rest_framework.response import Response
from rest_framework import status

from .models import Client, License, VerificationLog, Plan, SubscriptionAuditLog, RevokedToken
from .serializers import (
    LicenseVerificationSerializer,
    ClientLicenseCreateSerializer,
    PlanSerializer,
    RenewLicenseSerializer,
    LicenseUpdateSerializer,
    CompanyCreateSerializer,
    CompanySerializer,
    LicenseCreateSerializer,
    LicenseSerializer,
    EnterpriseGenerateSerializer,
)
import jwt
import uuid
from django.conf import settings
from .security import verify_signature, extract_client_ip
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenRefreshView
from django.contrib.auth import get_user_model
from django.utils.decorators import method_decorator
User = get_user_model()

logger = logging.getLogger(__name__)


def _get_license_by_id_or_key(identifier):
    """
    License ko UUID id se ya license_key (LIC-XXXX) se dhoondo, safely.
    UUID field me non-UUID string pass karne par Django ValueError/ValidationError
    deta hai (DoesNotExist nahi) - isliye dono ko yahan catch karte hain.
    Returns License instance or None.
    """
    try:
        return License.objects.get(id=identifier)
    except (License.DoesNotExist, ValueError, DjangoValidationError):
        pass
    try:
        return License.objects.get(license_key=identifier)
    except (License.DoesNotExist, ValueError, DjangoValidationError):
        return None


def _looks_like_jwt(value):
    """
    Enterprise license JWT hamesha 'header.payload.signature' (2 dots) format
    me hoti hai, jabke normal DB license_key 'LIC-XXXXXXXXXXXXXXXX' format me
    hai (koi dot nahi). Isi se dono ko distinguish karte hain.
    """
    return isinstance(value, str) and value.count('.') == 2 and not value.startswith('LIC-')


def _verify_enterprise_jwt(token, domain=None):
    """
    Enterprise JWT license verify karo (generate_enterprise_license se issue hui).
    Returns (response_dict, http_status) tuple - success ya failure dono ke liye.
    """
    secret = getattr(settings, 'LICENSE_JWT_SECRET', None)
    if not secret:
        return (
            {'valid': False, 'reason': 'Server not configured for license verification'},
            status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    try:
        payload = jwt.decode(token, secret, algorithms=['HS256'])
    except jwt.ExpiredSignatureError:
        return {'valid': False, 'reason': 'Enterprise license has expired'}, status.HTTP_403_FORBIDDEN
    except jwt.InvalidTokenError:
        return {'valid': False, 'reason': 'Invalid enterprise license token'}, status.HTTP_401_UNAUTHORIZED

    jti = payload.get('jti')
    if jti and RevokedToken.objects.filter(jti=jti).exists():
        return {'valid': False, 'reason': 'This enterprise license has been revoked'}, status.HTTP_403_FORBIDDEN

    company_id = payload.get('sub')
    try:
        company = Client.objects.get(id=company_id)
    except (Client.DoesNotExist, ValueError, DjangoValidationError):
        return {'valid': False, 'reason': 'Company for this license no longer exists'}, status.HTTP_404_NOT_FOUND

    if not company.is_active:
        return {'valid': False, 'reason': 'Client account is inactive'}, status.HTTP_403_FORBIDDEN

    if company.domain and domain and company.domain != domain:
        return (
            {'valid': False, 'reason': f'Domain mismatch. Expected: {company.domain}'},
            status.HTTP_403_FORBIDDEN,
        )

    # jti RevokedToken table ke against upar check ho chuka hai.

    response_data = {
        'valid': True,
        'reason': 'Enterprise license is valid and active',
        'license_type': 'enterprise_jwt',
        'plan': payload.get('plan'),
        'client_name': company.name,
        'client_domain': company.domain,
        'feature_flags': payload.get('feature_access', {}),
        'limits': payload.get('limits', {}),
        'location_restriction': payload.get('location_restriction', []),
        'concurrent_session_limit': payload.get('concurrent_session_limit', 1),
        'expiry_date': _dt.fromtimestamp(payload['exp']).isoformat() if payload.get('exp') else None,
    }
    return response_data, status.HTTP_200_OK


@method_decorator(ratelimit(key='ip', rate='30/m', method='POST', block=True), name='post')
class VerifyLicenseView(APIView):
    permission_classes = [AllowAny]
    # def post(self, request, *args, **kwargs):
    def post(self, request, *args, **kwargs):
        """
        License verification endpoint handler.
        """
        try:
            # Client IP extract karo
            client_ip = extract_client_ip(request)

            # Request body से data लो
            data = request.data
            license_key = data.get('license_key', '').strip()
            domain = (data.get('domain') or '').strip()

            # HMAC signature verify करो
            signature = request.META.get('HTTP_X_SIGNATURE', '')
            if not signature:
                logger.warning(f"Missing signature from IP: {client_ip}")
                return self._log_and_response(
                    license_key=license_key,
                    domain=domain,
                    ip=client_ip,
                    status_val='failed',
                    reason='Missing HMAC signature',
                    http_status=status.HTTP_401_UNAUTHORIZED
                )

            # Payload verify karo
            payload = {'license_key': license_key}
            if domain:
                payload['domain'] = domain

            if not verify_signature(payload, signature):
                logger.warning(f"Invalid signature from IP: {client_ip} for key: {license_key}")
                return self._log_and_response(
                    license_key=license_key,
                    domain=domain,
                    ip=client_ip,
                    status_val='failed',
                    reason='Invalid HMAC signature',
                    http_status=status.HTTP_401_UNAUTHORIZED
                )

            # Enterprise JWT license? (LIC- prefix wali DB keys se format se
            # alag hoti hai - dot-separated). Serializer validation se pehle
            # check karna zaroori hai kyunki JWT, license_key field ki
            # max_length se lamba hota hai.
            if _looks_like_jwt(license_key):
                response_data, jwt_http_status = _verify_enterprise_jwt(license_key, domain)
                log_status = 'success' if response_data.get('valid') else 'failed'
                try:
                    VerificationLog.objects.create(
                        license_key=license_key[:50],  # DB field 50 chars hai, JWT truncate karke log
                        domain=domain,
                        ip_address=client_ip,
                        status=log_status,
                        reason=response_data.get('reason', ''),
                    )
                except Exception as e:
                    logger.error(f"Failed to create verification log for enterprise JWT: {str(e)}")
                return Response(response_data, status=jwt_http_status)

            # Input validation करो
            serializer_data = {'license_key': license_key}
            if domain:
                serializer_data['domain'] = domain
            serializer = LicenseVerificationSerializer(data=serializer_data)
            if not serializer.is_valid():
                return self._log_and_response(
                    license_key=license_key,
                    domain=domain,
                    ip=client_ip,
                    status_val='failed',
                    reason=str(serializer.errors),
                    http_status=status.HTTP_400_BAD_REQUEST
                )

            # Database से license ढूंढो
            try:
                license_obj = License.objects.select_related('client', 'plan').get(
                    license_key=license_key
                )
            except License.DoesNotExist:
                logger.warning(f"License not found: {license_key}")
                return self._log_and_response(
                    license_key=license_key,
                    domain=domain,
                    ip=client_ip,
                    status_val='not_found',
                    reason='License key not found',
                    http_status=status.HTTP_404_NOT_FOUND
                )

            # License inactive है?
            if not license_obj.is_active:
                logger.warning(f"License inactive: {license_key}")
                return self._log_and_response(
                    license_key=license_key,
                    domain=domain,
                    ip=client_ip,
                    status_val='inactive',
                    reason='License is inactive',
                    http_status=status.HTTP_403_FORBIDDEN
                )

            # License client भी inactive है?
            if not license_obj.client.is_active:
                logger.warning(f"Client inactive for license: {license_key}")
                return self._log_and_response(
                    license_key=license_key,
                    domain=domain,
                    ip=client_ip,
                    status_val='inactive',
                    reason='Client account is inactive',
                    http_status=status.HTTP_403_FORBIDDEN
                )

            if license_obj.is_suspended:
                logger.warning(f"License suspended: {license_key}")
                return self._log_and_response(
                    license_key=license_key,
                    domain=domain,
                    ip=client_ip,
                    status_val='inactive',
                    reason=f'License is suspended: {license_obj.suspension_reason or "Contact support"}',
                    http_status=status.HTTP_403_FORBIDDEN
                )

            # License expired है?
            if license_obj.is_expired:
                logger.warning(f"License expired: {license_key}")
                return self._log_and_response(
                    license_key=license_key,
                    domain=domain,
                    ip=client_ip,
                    status_val='expired',
                    reason='License has expired',
                    http_status=status.HTTP_403_FORBIDDEN
                )
            if license_obj.client.domain and domain and license_obj.client.domain != domain:
                logger.warning(
                    f"Domain mismatch for {license_key}: "
                    f"expected {license_obj.client.domain}, got {domain}"
                )
                return self._log_and_response(
                    license_key=license_key,
                    domain=domain,
                    ip=client_ip,
                    status_val='domain_mismatch',
                    reason=f'Domain mismatch. Expected: {license_obj.client.domain}',
                    http_status=status.HTTP_403_FORBIDDEN
                )

            # सब कुछ ठीक है - License valid है!
            logger.info(f"License verified successfully: {license_key}")

            # Success log करो
            VerificationLog.objects.create(
                license_key=license_key,
                domain=domain,
                ip_address=client_ip,
                status='success',
                reason='License verified successfully'
            )

            # Success response
            response_data = {
                'valid': True,
                'reason': 'License is valid and active',
                'plan': {
                    'slug': license_obj.plan.slug,
                    'name': license_obj.plan.name,
                    'price_per_month': str(license_obj.plan.price_per_month),
                    'feature_flags': license_obj.plan.feature_flags,
                    'limits': license_obj.plan.limits,
                    'module_access': license_obj.plan.module_access,
                },
                'expiry_date': license_obj.expiry_date.isoformat(),
                'days_remaining': license_obj.days_remaining,
                'client_id': str(license_obj.client.id),
                'client_name': license_obj.client.name,
                'client_email': license_obj.client.email,
                'client_domain': license_obj.client.domain,
                'primary_admin_email': (
                    license_obj.client.primary_admin.email
                    if license_obj.client.primary_admin
                    else None
                ),
                'feature_flags': license_obj.feature_flags or license_obj.plan.feature_flags,
                'limits': license_obj.limits or license_obj.plan.limits,
                'module_access': license_obj.module_access or license_obj.plan.module_access,
                'is_suspended': license_obj.is_suspended,
                'suspension_reason': license_obj.suspension_reason,
                'auto_renew': license_obj.auto_renew,
                'renewal_cycle': license_obj.renewal_cycle,
            }

            return Response(response_data, status=status.HTTP_200_OK)

        except Exception as e:
            logger.error(f"Unexpected error in license verification: {str(e)}", exc_info=True)
            return Response(
                {
                    'valid': False,
                    'reason': 'Internal server error'
                },
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )

    def _log_and_response(self, license_key, domain, ip, status_val, reason, http_status):
        """
        Verification log create karo aur error response bhej do.
        """
        try:
            VerificationLog.objects.create(
                license_key=license_key,
                domain=domain,
                ip_address=ip,
                status=status_val,
                reason=reason
            )
        except Exception as e:
            logger.error(f"Failed to create verification log: {str(e)}")

        response_data = {
            'valid': False,
            'reason': reason
        }
        return Response(response_data, status=http_status)


@csrf_exempt
@ratelimit(key='ip', rate='10/m', method='POST', block=True)
@api_view(['POST'])
@permission_classes([AllowAny])
def admin_login(request):
    """Superuser login endpoint for Subscription admin."""
    username = request.data.get('username', '').strip()
    password = request.data.get('password', '').strip()

    if not username or not password:
        return Response(
            {"detail": "username and password are required"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    user = authenticate(request, username=username, password=password)

    if user is None or not user.is_active:
        return Response(
            {"detail": "Invalid admin credentials"},
            status=status.HTTP_401_UNAUTHORIZED,
        )

    if not (user.is_staff or user.is_superuser):
        return Response(
            {"detail": "Admin permissions required"},
            status=status.HTTP_403_FORBIDDEN,
        )

    # Generate JWT Tokens
    refresh = RefreshToken.for_user(user)

    return Response({
        "detail": "Superuser login successful",
        "access": str(refresh.access_token),
        "refresh": str(refresh),
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "is_staff": user.is_staff,
            "is_superuser": user.is_superuser,
        }
    }, status=status.HTTP_200_OK)


@api_view(['POST'])
@ratelimit(key='ip', rate='10/m', method='POST', block=True)
@permission_classes([AllowAny])
def auth_login(request):
    """
    Super Admin login using email + password. Returns access and refresh tokens.

    FIX: pehle User.objects.get(email=...) karke agar user na mile to turant
    return kar dete the - isse response time se pata chal jata tha ke email
    registered hai ya nahi (timing/enumeration leak). Ab hum authenticate() ko
    hamesha call karte hain (fallback username = email khud), jisse
    Django ka ModelBackend har case me password hasher chalata hai aur
    timing consistent rehta hai.
    """
    from .serializers import AuthLoginSerializer

    serializer = AuthLoginSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    email = serializer.validated_data['email']
    password = serializer.validated_data['password']

    try:
        username = User.objects.get(email__iexact=email).get_username()
    except User.DoesNotExist:
        # Existing na hone par bhi authenticate() ko call karte hain taaki
        # timing profile same rahe (Django internally dummy hasher chalata hai).
        username = email

    user = authenticate(request, username=username, password=password)
    if user is None or not user.is_active:
        return Response({'detail': 'Invalid credentials'}, status=status.HTTP_401_UNAUTHORIZED)

    # Allow only admin users to login here
    if not (user.is_staff or user.is_superuser):
        return Response({'detail': 'Admin permissions required'}, status=status.HTTP_403_FORBIDDEN)

    refresh = RefreshToken.for_user(user)
    user_data = {
        'id': user.id,
        'username': getattr(user, 'username', ''),
        'email': user.email,
        'is_staff': user.is_staff,
        'is_superuser': user.is_superuser,
    }

    return Response({
        'detail': 'Login successful',
        'access': str(refresh.access_token),
        'refresh': str(refresh),
        'user': user_data,
    }, status=status.HTTP_200_OK)


@api_view(['POST'])
@permission_classes([AllowAny])
def auth_logout(request):
    """Logout by blacklisting refresh token (if blacklisting enabled)."""
    refresh_token = request.data.get('refresh')
    if not refresh_token:
        return Response({'detail': 'refresh token required'}, status=status.HTTP_400_BAD_REQUEST)

    try:
        token = RefreshToken(refresh_token)
        try:
            token.blacklist()
        except AttributeError:
            pass
        return Response({'detail': 'Logout successful'}, status=status.HTTP_200_OK)
    except Exception:
        return Response({'detail': 'Invalid refresh token'}, status=status.HTTP_400_BAD_REQUEST)


@api_view(['GET'])
@permission_classes([IsAdminUser])
def auth_profile(request):
    """Return profile for authenticated admin user."""
    from .serializers import ProfileSerializer
    user = request.user
    serializer = ProfileSerializer({
        'id': user.id,
        'username': getattr(user, 'username', ''),
        'email': user.email,
        'is_staff': user.is_staff,
        'is_superuser': user.is_superuser,
    })
    return Response(serializer.data, status=status.HTTP_200_OK)


@api_view(['POST'])
@permission_classes([IsAdminUser])
def create_client_license(request):
    """Create a new client and license from admin API."""
    serializer = ClientLicenseCreateSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    data = serializer.validated_data
    client = Client.objects.create(
        name=data['name'],
        email=data['email'],
        domain=data.get('domain') or None,
        is_active=data.get('client_is_active', True),
    )

    expiry_days = data.get('expiry_days', 30)
    expiry_date = timezone.now() + timedelta(days=expiry_days)

    license_obj = License.objects.create(
        client=client,
        plan=data['plan'],
        expiry_date=expiry_date,
        is_active=data.get('license_is_active', True),
        auto_renew=data.get('auto_renew', True),
        renewal_cycle=data.get('renewal_cycle', 'monthly'),
        feature_flags=data.get('feature_flags', {}),
        limits=data.get('limits', {}),
        module_access=data.get('module_access', {}),
    )

    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='create_client',
        target_type='Client',
        target_id=str(client.id),
        details={'name': client.name, 'email': client.email, 'domain': client.domain},
    )

    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='create_license',
        target_type='License',
        target_id=str(license_obj.id),
        details={
            'client_id': str(client.id),
            'plan': license_obj.plan.slug,
            'expiry_date': license_obj.expiry_date.isoformat(),
            'auto_renew': license_obj.auto_renew,
            'renewal_cycle': license_obj.renewal_cycle,
        },
    )

    return Response({
        'detail': 'Client and license created successfully',
        'client_id': str(client.id),
        'license_key': license_obj.license_key,
        'plan': license_obj.plan.slug,
        'expiry_date': license_obj.expiry_date.isoformat(),
    }, status=status.HTTP_201_CREATED)


@api_view(['GET', 'POST'])
@permission_classes([IsAdminUser])
def plan_list_create(request):
    if request.method == 'GET':
        plans = Plan.objects.filter(is_active=True).order_by('price_per_month', 'name')
        serializer = PlanSerializer(plans, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)

    serializer = PlanSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    plan = serializer.save()

    audit_details = dict(serializer.validated_data)
    if audit_details.get('owner_company'):
        audit_details['owner_company'] = str(audit_details['owner_company'].id)

    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='create_plan',
        target_type='Plan',
        target_id=str(plan.id),
        details=audit_details,
    )

    return Response(serializer.data, status=status.HTTP_201_CREATED)

@api_view(['GET', 'PUT', 'PATCH'])
@permission_classes([IsAdminUser])
def plan_detail(request, slug):
    try:
        plan = Plan.objects.get(slug=slug)
    except Plan.DoesNotExist:
        return Response({'detail': 'Plan not found'}, status=status.HTTP_404_NOT_FOUND)

    if request.method == 'GET':
        serializer = PlanSerializer(plan)
        return Response(serializer.data, status=status.HTTP_200_OK)

    serializer = PlanSerializer(plan, data=request.data, partial=(request.method == 'PATCH'))
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    plan = serializer.save()

    audit_details = dict(serializer.validated_data)
    if audit_details.get('owner_company'):
        audit_details['owner_company'] = str(audit_details['owner_company'].id)

    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='change_plan',
        target_type='Plan',
        target_id=str(plan.id),
        details=audit_details,
    )
    return Response(serializer.data, status=status.HTTP_200_OK)


@api_view(['GET'])
@permission_classes([IsAdminUser])
def companies_dashboard(request):
    total = Client.objects.count()
    active = Client.objects.filter(is_active=True).count()
    suspended = Client.objects.filter(is_active=False).count()
    expiring_soon = License.objects.filter(expiry_date__lte=timezone.now() + timedelta(days=30)).count()
    return Response({
        'total_companies': total,
        'active_companies': active,
        'suspended_companies': suspended,
        'expiring_soon': expiring_soon,
    }, status=status.HTTP_200_OK)


@api_view(['GET', 'POST'])
@permission_classes([IsAdminUser])
def companies_list_create(request):
    if request.method == 'GET':
        qs = Client.objects.order_by('-created_at')
        serializer = CompanySerializer(qs, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)

    # Create company with primary admin
    create_serializer = CompanyCreateSerializer(data=request.data)
    if not create_serializer.is_valid():
        return Response(create_serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    data = create_serializer.validated_data
    company = Client.objects.create(
        name=data['name'],
        email=data.get('email'),
        domain=None,
        state=data.get('state', ''),
        country=data.get('country', ''),
        time_zone=data.get('time_zone', ''),
        address=data.get('address', ''),
        tax_id=data.get('tax_id', ''),
        phone=data.get('phone', ''),
        settings={},
        is_active=True,
    )

    # create primary admin user
    # FIX: pehle exception silently swallow ho jati thi aur company bina
    # primary_admin ke 201 ke saath create ho jati thi. Ab agar admin user
    # banane me fail ho, to company ko rollback (delete) karke proper error
    # return karte hain - taaki partial/broken company kabhi na bane.
    admin_email = data['admin_email']
    admin_password = data['admin_password']
    try:
        user = User.objects.create_user(username=admin_email, email=admin_email, password=admin_password)
        company.primary_admin = user
        company.save()
    except Exception as e:
        logger.error(f"Failed to create primary admin for company {company.id}: {str(e)}")
        company.delete()
        return Response(
            {'detail': 'Failed to create company admin user. Company was not created.'},
            status=status.HTTP_400_BAD_REQUEST,
        )

    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='create_client',
        target_type='Client',
        target_id=str(company.id),
        details={'name': company.name, 'email': company.email},
    )

    return Response({'detail': 'Company created', 'company_id': str(company.id)}, status=status.HTTP_201_CREATED)


@api_view(['GET', 'PATCH', 'DELETE'])
@permission_classes([IsAdminUser])
def company_detail(request, company_id):
    try:
        company = Client.objects.get(id=company_id)
    except (Client.DoesNotExist, ValueError, DjangoValidationError):
        return Response({'detail': 'Company not found'}, status=status.HTTP_404_NOT_FOUND)

    if request.method == 'GET':
        serializer = CompanySerializer(company)
        return Response(serializer.data, status=status.HTTP_200_OK)

    if request.method == 'PATCH':
        serializer = CompanySerializer(company, data=request.data, partial=True)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        serializer.save()
        SubscriptionAuditLog.objects.create(
            admin_user=request.user,
            action='change_plan',
            target_type='Client',
            target_id=str(company.id),
            details=serializer.validated_data,
        )
        return Response(serializer.data, status=status.HTTP_200_OK)

    # DELETE
    company.delete()
    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='create_client',
        target_type='Client',
        target_id=str(company_id),
        details={'deleted': True},
    )
    return Response({'detail': 'Company deleted'}, status=status.HTTP_204_NO_CONTENT)


@api_view(['GET', 'POST'])
@permission_classes([IsAdminUser])
def licenses_list_create(request):
    if request.method == 'GET':
        qs = License.objects.select_related('client', 'plan').order_by('-created_at')
        serializer = LicenseSerializer(qs, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)

    # Create license for existing company
    create_serializer = LicenseCreateSerializer(data=request.data)
    if not create_serializer.is_valid():
        return Response(create_serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    data = create_serializer.validated_data
    # Resolve company by id or email
    company_identifier = data['company']
    company = None
    try:
        company = Client.objects.get(id=company_identifier)
    except (Client.DoesNotExist, ValueError, DjangoValidationError):
        try:
            company = Client.objects.get(email=company_identifier)
        except Client.DoesNotExist:
            return Response({'detail': 'Company not found'}, status=status.HTTP_404_NOT_FOUND)

    expiry_date = timezone.make_aware(_dt.combine(data['expiration_date'], _dt.min.time()))
    
    limits = data.get('role_limits', {})
    module_access = data.get('module_access', {})
    plan = data['plan']   # SlugRelatedField se already validated Plan instance mil gaya

    license_obj = License.objects.create(
        client=company,
        plan=plan,
        expiry_date=expiry_date,
        is_active=True,
        feature_flags={},
        limits=limits,
        module_access=module_access,
    )
    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='create_license',
        target_type='License',
        target_id=str(license_obj.id),
        details={'company_id': str(company.id),
                 'plan':plan.slug,
                  'expiry_date': license_obj.expiry_date.isoformat()
                  },
    )

    return Response({'detail': 'License created', 'license_id': str(license_obj.id), 'license_key': license_obj.license_key}, status=status.HTTP_201_CREATED)


@api_view(['GET', 'PATCH', 'DELETE'])
@permission_classes([IsAdminUser])
def license_detail(request, license_id):
    license_obj = _get_license_by_id_or_key(license_id)
    if license_obj is None:
        return Response({'detail': 'License not found'}, status=status.HTTP_404_NOT_FOUND)

    if request.method == 'GET':
        serializer = LicenseSerializer(license_obj)
        return Response(serializer.data, status=status.HTTP_200_OK)

    if request.method == 'PATCH':
        upd = LicenseUpdateSerializer(data=request.data)
        if not upd.is_valid():
            return Response(upd.errors, status=status.HTTP_400_BAD_REQUEST)
        data = upd.validated_data
        for field in ('feature_flags', 'limits', 'module_access'):
            if field in data:
                setattr(license_obj, field, data[field])
        if 'is_active' in data:
            license_obj.is_active = data['is_active']
        if 'is_suspended' in data:
            license_obj.is_suspended = data['is_suspended']
        if 'suspension_reason' in data:
            license_obj.suspension_reason = data['suspension_reason']
        license_obj.save()
        SubscriptionAuditLog.objects.create(
            admin_user=request.user,
            action='update_license',
            target_type='License',
            target_id=str(license_obj.id),
            details={'changes': data},
        )
        return Response({'detail': 'License updated'}, status=status.HTTP_200_OK)

    # DELETE
    license_id_str = str(license_obj.id)
    license_obj.delete()
    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='renew_license',
        target_type='License',
        target_id=license_id_str,
        details={'deleted': True},
    )
    return Response({'detail': 'License deleted'}, status=status.HTTP_204_NO_CONTENT)


@api_view(['POST'])
@permission_classes([IsAdminUser])
def license_activate(request, license_id):
    license_obj = _get_license_by_id_or_key(license_id)
    if license_obj is None:
        return Response({'detail': 'License not found'}, status=status.HTTP_404_NOT_FOUND)
    license_obj.is_active = True
    license_obj.is_suspended = False
    license_obj.suspension_reason = ''
    license_obj.save()
    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='reactivate_license',
        target_type='License',
        target_id=str(license_obj.id),
        details={},
    )
    return Response({'detail': 'License activated'}, status=status.HTTP_200_OK)


@api_view(['POST'])
@permission_classes([IsAdminUser])
def license_disable(request, license_id):
    license_obj = _get_license_by_id_or_key(license_id)
    if license_obj is None:
        return Response({'detail': 'License not found'}, status=status.HTTP_404_NOT_FOUND)
    license_obj.is_active = False
    license_obj.save()
    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='suspend_license',
        target_type='License',
        target_id=str(license_obj.id),
        details={},
    )
    return Response({'detail': 'License disabled'}, status=status.HTTP_200_OK)


@api_view(['POST'])
@permission_classes([IsAdminUser])
def license_extend(request, license_id):
    # FIX: int(request.data.get(...)) crash karta tha agar value non-numeric ho.
    # Ab safely parse karte hain aur clear validation error dete hain.
    raw_extend_days = request.data.get('extend_days', 0)
    try:
        extend_days = int(raw_extend_days)
    except (TypeError, ValueError):
        return Response({'detail': 'extend_days must be a valid integer'}, status=status.HTTP_400_BAD_REQUEST)

    if extend_days <= 0:
        return Response({'detail': 'extend_days must be > 0'}, status=status.HTTP_400_BAD_REQUEST)

    license_obj = _get_license_by_id_or_key(license_id)
    if license_obj is None:
        return Response({'detail': 'License not found'}, status=status.HTTP_404_NOT_FOUND)

    license_obj.expiry_date = license_obj.expiry_date + timedelta(days=extend_days)
    license_obj.save()
    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='renew_license',
        target_type='License',
        target_id=str(license_obj.id),
        details={'extended_days': extend_days, 'expiry_date': license_obj.expiry_date.isoformat()},
    )
    return Response({'detail': 'License extended', 'expiry_date': license_obj.expiry_date.isoformat()}, status=status.HTTP_200_OK)


@api_view(['GET'])
@permission_classes([IsAdminUser])
def product_modules(request):
    """Return available product modules and submodules for license module_access."""
    modules = {
        'dashboard': {'submodules': []},
        'masters': {
            'submodules': [
                'customers', 'vendors', 'business partners', 'products', 'categories'
            ]
        },
        'inventory': {
            'submodules': [
                'batch management', 'barcode & movements', 'stock & adjustment', 'warehouse stock'
            ]
        },
        'purchase': {
            'submodules': [
                'purchase requisitions', 'approvals', 'purchase quotations', 'purchase orders',
                'GRN receipts', 'vender bills', 'debit notes'
            ]
        },
        'sale': {
            'submodules': [
                'customer inquiries', 'quotations', 'sale orders', 'delivery challan', 'invoices',
                'recurring invoices', 'credit notes', 'convert to invoice', 'POS Billing'
            ]
        },
        'accounts': {
            'submodules': [
                'charts of accounts', 'transactions', 'payments', 'refunds', 'trial balance',
                'profit & loss', 'balance sheet', 'cash ledger', 'customer ledger',
                'suppier ledger', 'payment report'
            ]
        },
        'expenses': {
            'submodules': ['expences', 'expence category', 'recurring expences', 'expence report']
        },
        'gst': {
            'submodules': [
                'dashboard', 'setting', 'HSN/SAC Master', 'sales invoices', 'purchase register',
                'itc tracker', 'reconciliation', 'GSTR-1', 'GSTR-3B', 'HSN Summary',
                'Compliance Calendar'
            ]
        },
        'report': {
            'submodules': ['sales report', 'purchase report', 'inventory valuation']
        },
        'pos': {'submodules': ['POS Billing']},
        'settings': {'submodules': ['settings', 'users', 'roles & permissions']}
    }
    return Response(modules, status=status.HTTP_200_OK)


@api_view(['GET'])
@permission_classes([IsAdminUser])
def enterprise_plans(request):
    plans = Plan.objects.filter(is_active=True).order_by('price_per_month', 'name')
    serializer = PlanSerializer(plans, many=True)
    return Response(serializer.data, status=status.HTTP_200_OK)


@api_view(['POST'])
@permission_classes([IsAdminUser])
def generate_enterprise_license(request, company_id):
    """Generate a signed JWT enterprise license for a company."""
    serializer = EnterpriseGenerateSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    data = serializer.validated_data
    try:
        company = Client.objects.get(id=company_id)
    except (Client.DoesNotExist, ValueError, DjangoValidationError):
        return Response({'detail': 'Company not found'}, status=status.HTTP_404_NOT_FOUND)

    try:
        plan = Plan.objects.get(id=data['plan_id'], is_active=True)
    except Plan.DoesNotExist:
        return Response({'detail': 'Plan not found'}, status=status.HTTP_404_NOT_FOUND)

    now = timezone.now()
    exp = now + timedelta(days=data.get('expiry_days', 365))

    payload = {
        'iss': getattr(settings, 'SITE_NAME', 'LicenseServer'),
        'jti': str(uuid.uuid4()),
        'sub': str(company.id),
        'plan': plan.slug,
        'limits': {
            'max_super_admins': data.get('max_super_admins', 1),
            'max_company_admins': data.get('max_company_admins', 1),
            'max_users': data.get('max_users', 1),
        },
        'feature_access': data.get('feature_access', {}),
        'location_restriction': data.get('location_restriction', []),
        'concurrent_session_limit': data.get('concurrent_session_limit', 1),
        'iat': int(now.timestamp()),
        'exp': int(exp.timestamp()),
    }

    secret = getattr(settings, 'LICENSE_JWT_SECRET', None)
    if not secret:
        return Response({'detail': 'Server not configured for license signing'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    token = jwt.encode(payload, secret, algorithm='HS256')

    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='create_license',
        target_type='License',
        target_id='enterprise',
        details={'company_id': str(company.id), 'plan': plan.slug, 'jti': payload['jti']},
    )

    return Response({'token': token, 'payload': payload}, status=status.HTTP_201_CREATED)


@api_view(['POST'])
@permission_classes([IsAdminUser])
def revoke_enterprise_license(request):
    """
    Enterprise JWT license ko revoke karo (expiry se pehle bhi cancel kar sako).
    Request body: {"jti": "<token ka jti>", "reason": "optional"}
    Ya seedha poora token bhej sakte ho: {"token": "<jwt>", "reason": "..."}
    """
    jti = request.data.get('jti', '').strip() if request.data.get('jti') else None
    token = request.data.get('token', '').strip() if request.data.get('token') else None
    reason = request.data.get('reason', '').strip() if request.data.get('reason') else ''

    if not jti and token:
        secret = getattr(settings, 'LICENSE_JWT_SECRET', None)
        if not secret:
            return Response({'detail': 'Server not configured for license signing'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        try:
            # signature_verification off - hum expired/tampered token bhi
            # revoke karne dena chahte hain, sirf jti nikalna hai
            decoded = jwt.decode(token, secret, algorithms=['HS256'], options={'verify_exp': False})
            jti = decoded.get('jti')
        except jwt.InvalidTokenError:
            return Response({'detail': 'Invalid token, could not extract jti'}, status=status.HTTP_400_BAD_REQUEST)

    if not jti:
        return Response({'detail': 'jti or token is required'}, status=status.HTTP_400_BAD_REQUEST)

    revoked, created = RevokedToken.objects.get_or_create(
        jti=jti,
        defaults={'revoked_by': request.user, 'reason': reason},
    )
    if not created:
        return Response({'detail': 'Token already revoked', 'jti': jti}, status=status.HTTP_200_OK)

    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='suspend_license',
        target_type='License',
        target_id='enterprise',
        details={'jti': jti, 'reason': reason},
    )

    return Response({'detail': 'Enterprise license revoked', 'jti': jti}, status=status.HTTP_200_OK)


@api_view(['POST'])
@permission_classes([IsAdminUser])
def renew_license(request):
    serializer = RenewLicenseSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    data = serializer.validated_data
    try:
        license_obj = License.objects.select_related('client', 'plan').get(license_key=data['license_key'])
    except License.DoesNotExist:
        return Response({'detail': 'License not found'}, status=status.HTTP_404_NOT_FOUND)

    actions = []
    if data.get('extend_days', 0) > 0:
        license_obj.expiry_date = license_obj.expiry_date + timedelta(days=data['extend_days'])
        actions.append(f"extended {data['extend_days']} days")

    if data.get('reactivate'):
        license_obj.is_active = True
        license_obj.is_suspended = False
        license_obj.suspension_reason = ''
        actions.append('reactivated')

    if data.get('suspension_reason'):
        license_obj.is_suspended = True
        license_obj.is_active = False
        license_obj.suspension_reason = data['suspension_reason']
        actions.append('suspended')

    license_obj.save()

    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='renew_license',
        target_type='License',
        target_id=str(license_obj.id),
        details={
            'actions': actions,
            'expiry_date': license_obj.expiry_date.isoformat(),
            'is_suspended': license_obj.is_suspended,
            'suspension_reason': license_obj.suspension_reason,
        },
    )

    return Response({
        'detail': 'License updated successfully',
        'license_key': license_obj.license_key,
        'expiry_date': license_obj.expiry_date.isoformat(),
        'is_suspended': license_obj.is_suspended,
        'suspension_reason': license_obj.suspension_reason,
        'days_remaining': license_obj.days_remaining,
    }, status=status.HTTP_200_OK)


@api_view(['PATCH'])
@permission_classes([IsAdminUser])
def update_license(request, license_key):
    """Patch endpoint to update license limits, features, module access and status."""
    try:
        license_obj = License.objects.get(license_key=license_key)
    except License.DoesNotExist:
        return Response({'detail': 'License not found'}, status=status.HTTP_404_NOT_FOUND)

    update_serializer = LicenseUpdateSerializer(data=request.data)
    if not update_serializer.is_valid():
        return Response(update_serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    data = update_serializer.validated_data
    changed = {}
    for field in ('feature_flags', 'limits', 'module_access'):
        if field in data:
            setattr(license_obj, field, data[field])
            changed[field] = data[field]

    if 'is_active' in data:
        license_obj.is_active = data['is_active']
        changed['is_active'] = data['is_active']
    if 'is_suspended' in data:
        license_obj.is_suspended = data['is_suspended']
        changed['is_suspended'] = data['is_suspended']
    if 'suspension_reason' in data:
        license_obj.suspension_reason = data['suspension_reason']
        changed['suspension_reason'] = data['suspension_reason']
    if 'auto_renew' in data:
        license_obj.auto_renew = data['auto_renew']
        changed['auto_renew'] = data['auto_renew']
    if 'renewal_cycle' in data:
        license_obj.renewal_cycle = data['renewal_cycle']
        changed['renewal_cycle'] = data['renewal_cycle']

    license_obj.save()

    SubscriptionAuditLog.objects.create(
        admin_user=request.user,
        action='update_license',
        target_type='License',
        target_id=str(license_obj.id),
        details={'changes': changed},
    )

    return Response({'detail': 'License updated', 'license_key': license_obj.license_key}, status=status.HTTP_200_OK)