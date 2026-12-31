from rest_framework import serializers

from lending.models import Loan


class LoanSerializer(serializers.ModelSerializer):
    class Meta:
        model = Loan
        fields = ["id", "book", "due_on", "returned_at", "fine_cents"]
        read_only_fields = ["returned_at", "fine_cents"]
