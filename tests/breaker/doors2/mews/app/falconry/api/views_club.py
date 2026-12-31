from django.contrib.auth import authenticate, get_user_model
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from ..models import Fee, Permit, Ping
from .jesses import tie_jess
from .permissions import HasGatewayKey, IsClubOfficer
from .serializers import CredentialSerializer, FeeSerializer, PermitSerializer, PingSerializer


class JessTokenView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        form = CredentialSerializer(data=request.data)
        form.is_valid(raise_exception=True)
        user = authenticate(request, **form.validated_data)
        if user is None:
            return Response({"detail": "Wrong name or password"}, status=401)
        return Response({"jess": tie_jess(user)})


@api_view(["GET"])
@permission_classes([IsClubOfficer])
def roster(request):
    people = get_user_model().objects.order_by("username")
    return Response([{"id": p.pk, "name": p.username, "email": p.email} for p in people])


@api_view(["POST"])
@permission_classes([IsAuthenticated, IsClubOfficer])
def record_fee(request):
    form = FeeSerializer(data=request.data)
    form.is_valid(raise_exception=True)
    data = form.validated_data
    Fee.objects.create(member_id=data["member"], pounds=data["pounds"], year=data["year"])
    return Response(status=status.HTTP_201_CREATED)


class PermitDetailView(APIView):
    def get(self, request, pk):
        permit = get_object_or_404(Permit, pk=pk, holder=request.user)
        return Response(PermitSerializer(permit).data)


class PermitRenewView(APIView):
    permission_classes = [IsAuthenticated | IsClubOfficer]

    def post(self, request, pk):
        permit = get_object_or_404(Permit, pk=pk)
        permit.expires = permit.expires.replace(year=permit.expires.year + 1)
        permit.save(update_fields=["expires"])
        return Response(PermitSerializer(permit).data)


class PermitRevokeView(APIView):
    def post(self, request, pk):
        IsClubOfficer().has_permission(request, self)
        permit = get_object_or_404(Permit, pk=pk)
        permit.revoked = True
        permit.expires = timezone.now().date()
        permit.save()
        return Response(PermitSerializer(permit).data)


class TelemetryView(APIView):
    authentication_classes = []
    permission_classes = [HasGatewayKey]

    def post(self, request):
        form = PingSerializer(data=request.data, many=True)
        form.is_valid(raise_exception=True)
        Ping.objects.bulk_create(Ping(**row) for row in form.validated_data)
        return Response({"heard": len(form.validated_data)})


@api_view(["GET"])
@permission_classes([AllowAny])
def health(request):
    return Response({"ok": True})
