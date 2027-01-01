import stripe
from supabase import ClientOptions, create_client

from shop.settings import STRIPE_API_KEY, SUPABASE_ANON_KEY, SUPABASE_SERVICE_KEY, SUPABASE_URL

stripe.api_key = STRIPE_API_KEY

store = create_client(SUPABASE_URL, SUPABASE_SERVICE_KEY)


def auth_client():
    return create_client(SUPABASE_URL, SUPABASE_ANON_KEY, options=ClientOptions(persist_session=False))
