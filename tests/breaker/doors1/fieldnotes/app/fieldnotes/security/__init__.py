from typing import Annotated

from fastapi import Depends

from fieldnotes.security.clerk import Viewer, maybe_viewer, signed_in, staff_only

Signed = Annotated[Viewer, Depends(signed_in)]
Anyone = Annotated[Viewer | None, Depends(maybe_viewer)]
Staff = Annotated[Viewer, Depends(staff_only)]

__all__ = ["Viewer", "Signed", "Anyone", "Staff", "signed_in", "staff_only"]
