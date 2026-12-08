"""Request and response models for POST /secure-inquiry."""

from pydantic import BaseModel, ConfigDict, Field, field_validator


class InquiryRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    userId: str = Field(min_length=1, max_length=128)
    message: str = Field(min_length=1, max_length=8000)

    @field_validator("userId", "message")
    @classmethod
    def reject_blank(cls, value: str) -> str:
        if value.strip() == "":
            raise ValueError("must not be blank")
        return value


class InquiryResponse(BaseModel):
    answer: str
    redactedMessage: str
