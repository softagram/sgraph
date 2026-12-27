from enum import Enum


class FilterAssociations(Enum):
    Ignore = 1
    Direct = 2
    DirectAndIndirect = 3


# Old misspelled name, kept as an alias so existing imports keep working.
FilterAssocations = FilterAssociations


class HaveAttributes(Enum):
    Ignore = 1
    IncludeCopy = 2
    IncludeReference = 3
