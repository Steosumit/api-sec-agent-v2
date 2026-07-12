from pydantic import BaseModel, Field
from typing import List

class EndpointInfo(BaseModel):
    url: str = Field(..., description="The full URL of the discovered API endpoint")
    method: str = Field(..., description="The HTTP method used (e.g., GET, POST, PUT, DELETE)")
    purpose: str = Field(default="", description="Inferred purpose of the endpoint based on context")

class EndpointRegistry(BaseModel):
    endpoints: List[EndpointInfo] = Field(default_factory=list, description="A list of discovered API endpoints")
    skipped_endpoints: List[EndpointInfo] = Field(default_factory=list, description="A list of API endpoints that were skipped due to timeouts or errors")
