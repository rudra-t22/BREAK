from django.contrib.auth.models import User
from rest_framework import generics, permissions
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from accounts.permissions import IsLibrarian
from accounts.serializers import ProfileSerializer, SignupSerializer


class SignupView(generics.CreateAPIView):
    serializer_class = SignupSerializer
    authentication_classes = []
    permission_classes = [permissions.AllowAny]


class ProfileView(generics.RetrieveAPIView):
    serializer_class = ProfileSerializer

    def get_object(self):
        return self.request.user


class MemberList(generics.ListAPIView):
    queryset = User.objects.order_by("id")
    serializer_class = ProfileSerializer


@api_view(["POST"])
@permission_classes([IsLibrarian])
def suspend_member(request, pk):
    User.objects.filter(pk=pk).update(is_active=False)
    return Response(status=204)
