package result

import "strconv"

// Decimal is written with a fraction even when it is whole: the index of a day
// takes the type of a field from its first event, and a plain 0 or 1 there
// would make the field an integer.
type Decimal float64

func (d Decimal) MarshalJSON() ([]byte, error) {
	return strconv.AppendFloat(nil, float64(d), 'f', 4, 64), nil
}
