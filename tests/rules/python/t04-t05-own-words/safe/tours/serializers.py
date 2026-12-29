from rest_framework import serializers


class ExtraFeeSerializer(serializers.Serializer):
    fee = serializers.DecimalField(max_digits=8, decimal_places=2)

    # Nothing here shows whether a seller or a visitor sends this.
    def create(self, validated_data):
        fee = validated_data["fee"]
        return Booking.objects.create(amount=fee, tour=self.context["tour"])
