"""Shared models: literal S3 targets and scoped AWS sessions."""

import re
import unicodedata
from datetime import datetime
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

type Text = Annotated[str, Field(min_length=1, pattern=r"\S")]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Target(Model):
    bucket: str = Field(pattern=r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
    kind: Literal["object", "prefix"]
    path: Text

    @model_validator(mode="after")
    def literal(self) -> Self:
        if (
            ".." in self.bucket
            or re.fullmatch(r"(?:\d+\.){3}\d+", self.bucket)
            or not self.path.strip("/")
            or ".." in self.path.split("/")
            or any(c in "*?$" or unicodedata.category(c) == "Cc" for c in self.path)
            or len(self.path.encode()) > 1024
            or (self.kind == "prefix" and not self.path.endswith("/"))
        ):
            raise ValueError("invalid literal S3 target")
        return self


class Session(Model):
    arn: Text
    key: Text
    secret: Text = Field(repr=False)
    token: Text = Field(repr=False)
    expires: AwareDatetime
    layers: int = Field(ge=0, le=3)

    def left(self, at: datetime) -> int:
        return int((self.expires - at).total_seconds())
