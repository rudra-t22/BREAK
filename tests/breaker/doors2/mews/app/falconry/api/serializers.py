from rest_framework import serializers

from ..models import Bird, HuntRecord, Permit, Ping, Weighing


class BirdSerializer(serializers.ModelSerializer):
    class Meta:
        model = Bird
        fields = ["id", "name", "species", "ring_number", "flying_weight_g", "keeper"]
        read_only_fields = ["keeper"]


class WeighingSerializer(serializers.ModelSerializer):
    class Meta:
        model = Weighing
        fields = ["id", "grams", "taken_at"]


class HuntSerializer(serializers.ModelSerializer):
    class Meta:
        model = HuntRecord
        fields = ["id", "bird", "quarry", "flown_on"]


class PermitSerializer(serializers.ModelSerializer):
    class Meta:
        model = Permit
        fields = ["id", "reference", "expires", "revoked"]


class PingSerializer(serializers.ModelSerializer):
    class Meta:
        model = Ping
        fields = ["ring_number", "latitude", "longitude"]


class CredentialSerializer(serializers.Serializer):
    username = serializers.CharField()
    password = serializers.CharField(write_only=True)


class FeeSerializer(serializers.Serializer):
    member = serializers.IntegerField()
    pounds = serializers.DecimalField(max_digits=7, decimal_places=2)
    year = serializers.IntegerField(min_value=2000)
