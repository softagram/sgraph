from enum import Enum


class FilterAssociations(Enum):
    Ignore = 1
    Direct = 2
    DirectAndIndirect = 3


# Keep the original spelling for existing imports and pickled enum members.
FilterAssocations = FilterAssociations


class HaveAttributes(Enum):
    Ignore = 1
    IncludeCopy = 2
    IncludeReference = 3
