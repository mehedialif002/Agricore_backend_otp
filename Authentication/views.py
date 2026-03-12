from django.conf import settings
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework import status
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer
from rest_framework_simplejwt.views import TokenObtainPairView
from google.oauth2 import id_token
from google.auth.transport import requests as google_requests
from django.core.mail import send_mail
from django.utils import timezone
from datetime import timedelta
from .serializers import RegisterSerializer
from .models import User


# ── OTP Email ──
def send_otp_email(user):
    otp = user.generate_otp()
    send_mail(
        subject='AgriCore - Email Verification OTP',
        message=f'''
আপনার AgriCore account verify করতে এই OTP টি ব্যবহার করুন:

OTP: {otp}

এই OTP ৫ মিনিটের জন্য valid।

ধন্যবাদ,
AgriCore Team
        ''',
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[user.email],
        fail_silently=False,
    )


# ── Custom JWT Token ──
class CustomTokenObtainPairSerializer(TokenObtainPairSerializer):
    @classmethod
    def get_token(cls, user):
        token = super().get_token(user)
        token['role']       = user.role
        token['email']      = user.email
        token['first_name'] = user.first_name
        token['last_name']  = user.last_name
        return token

    def validate(self, attrs):
        # ✅ is_verified check — verify না হলে login করতে দেবো না
        user = User.objects.filter(email=attrs.get('email')).first()
        if user and not user.is_verified:
            raise Exception("Email verify করুন। OTP check করুন।")

        data = super().validate(attrs)
        data['role']       = self.user.role
        data['email']      = self.user.email
        data['first_name'] = self.user.first_name
        data['last_name']  = self.user.last_name
        return data

class CustomTokenObtainPairView(TokenObtainPairView):
    serializer_class = CustomTokenObtainPairSerializer


# ── Register ──
@api_view(['POST'])
def register_customer(request):
    serializer = RegisterSerializer(data=request.data)
    if serializer.is_valid():
        user = serializer.save()

        # ✅ OTP verify না হওয়া পর্যন্ত inactive রাখো
        user.is_verified = False
        user.is_active   = False
        user.save()

        # ✅ Email পাঠাও — ব্যর্থ হলে user delete করো
        try:
            send_otp_email(user)
        except Exception as e:
            user.delete()
            return Response({
                "message": f"Email পাঠানো যায়নি: {str(e)}",
                "status": False
            }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

        return Response({
            "message": "Registration successful! Email এ OTP পাঠানো হয়েছে।",
            "status":  True,
            "email":   user.email
        }, status=status.HTTP_201_CREATED)

    return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


# ── Verify OTP ──
@api_view(['POST'])
def verify_otp(request):
    email = request.data.get('email')
    otp   = request.data.get('otp')

    if not email or not otp:
        return Response({'error': 'Email এবং OTP দিন।'}, status=status.HTTP_400_BAD_REQUEST)

    try:
        user = User.objects.get(email=email)
    except User.DoesNotExist:
        return Response({'error': 'User পাওয়া যায়নি।'}, status=status.HTTP_404_NOT_FOUND)

    if not user.otp or not user.otp_created_at:
        return Response({'error': 'OTP পাওয়া যায়নি। নতুন OTP নিন।'}, status=status.HTTP_400_BAD_REQUEST)

    if timezone.now() > user.otp_created_at + timedelta(minutes=5):
        user.delete()  # ✅ Expire হলে user delete
        return Response({'error': 'OTP expire হয়ে গেছে। আবার Register করুন।'}, status=status.HTTP_400_BAD_REQUEST)

    if user.otp != otp:
        return Response({'error': 'OTP ভুল হয়েছে।'}, status=status.HTTP_400_BAD_REQUEST)

    # ✅ Verify সফল
    user.is_verified    = True
    user.is_active      = True
    user.otp            = None
    user.otp_created_at = None
    user.save()

    refresh = RefreshToken.for_user(user)
    return Response({
        "message":    "Email verify সফল!",
        "status":     True,
        "role":       user.role,
        "email":      user.email,
        "first_name": user.first_name,
        "tokens": {
            "access":  str(refresh.access_token),
            "refresh": str(refresh)
        }
    }, status=status.HTTP_200_OK)


# ── Resend OTP ──
@api_view(['POST'])
def resend_otp(request):
    email = request.data.get('email')
    try:
        user = User.objects.get(email=email)
        if user.is_verified:
            return Response({'error': 'Email already verified।'}, status=status.HTTP_400_BAD_REQUEST)
        send_otp_email(user)
        return Response({'message': 'নতুন OTP পাঠানো হয়েছে।', 'status': True})
    except User.DoesNotExist:
        return Response({'error': 'User পাওয়া যায়নি।'}, status=status.HTTP_404_NOT_FOUND)
    except Exception as e:
        return Response({'error': f'Email পাঠানো যায়নি: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


# ── Dashboard ──
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def dashboard(request):
    return Response({
        "message": f"Welcome {request.user.first_name}",
        "role":    request.user.role,
        "email":   request.user.email
    })


# ── Logout ──
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def logout_view(request):
    try:
        refresh_token = request.data.get("refresh")
        if not refresh_token:
            return Response({"error": "Refresh token required"}, status=status.HTTP_400_BAD_REQUEST)
        token = RefreshToken(refresh_token)
        token.blacklist()
        return Response({"message": "Logged out successfully"}, status=status.HTTP_200_OK)
    except Exception as e:
        return Response({"error": str(e)}, status=status.HTTP_400_BAD_REQUEST)


# ── Google Login ──
@api_view(['POST'])
def google_auth(request):
    token = request.data.get('token')
    if not token:
        return Response({'error': 'Token is required'}, status=status.HTTP_400_BAD_REQUEST)

    try:
        id_info = id_token.verify_oauth2_token(
            token,
            google_requests.Request(),
            settings.GOOGLE_OAUTH_CLIENT_ID
        )
        email      = id_info['email']
        first_name = id_info.get('given_name', '')
        last_name  = id_info.get('family_name', '')

        user, created = User.objects.get_or_create(email=email)
        if created:
            user.first_name          = first_name
            user.last_name           = last_name
            user.registration_method = 'google'
            user.is_verified         = True
            user.is_active           = True
            user.save()
        else:
            if user.registration_method != 'google':
                return Response({'error': 'এই email দিয়ে আগে অন্যভাবে register হয়েছে।', 'status': False}, status=status.HTTP_403_FORBIDDEN)

        refresh = RefreshToken.for_user(user)
        return Response({
            "tokens":     {"access": str(refresh.access_token), "refresh": str(refresh)},
            "status":     True,
            "role":       user.role,
            "email":      user.email,
            "first_name": user.first_name,
        }, status=status.HTTP_200_OK)

    except ValueError:
        return Response({'error': 'Invalid token', 'status': False}, status=status.HTTP_400_BAD_REQUEST)

@api_view(['POST'])
def register_customer(request):
    try:
        serializer = RegisterSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.save()
            user.is_verified = False
            user.is_active   = False
            user.save()

            try:
                send_otp_email(user)
            except Exception as email_error:
                user.delete()
                print(f"EMAIL ERROR: {email_error}")  # ✅ terminal এ দেখাবে
                return Response({
                    "message": f"Email error: {str(email_error)}",
                    "status": False
                }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

            return Response({
                "message": "Registration successful! Email এ OTP পাঠানো হয়েছে।",
                "status":  True,
                "email":   user.email
            }, status=status.HTTP_201_CREATED)

        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    except Exception as e:
        print(f"REGISTER ERROR: {e}")  # ✅ terminal এ দেখাবে
        return Response({"message": str(e), "status": False}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
# ── Home ──
@api_view(['GET'])
def home(request):
    return Response("Hello World")