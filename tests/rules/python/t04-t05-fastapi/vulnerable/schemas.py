from pydantic import BaseModel


class Buy(BaseModel):
    product_id: str
    quantity: int
