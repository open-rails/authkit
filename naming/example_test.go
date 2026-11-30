package naming_test

import (
	"fmt"

	"github.com/open-rails/authkit/naming"
)

// Lookalikes and case share a key; the name keeps its spelling.
func ExampleKey() {
	for _, name := range []string{"DarkAngel", "darkangeI", "DARKANGE1", " M00nlight ", "rnoonIight"} {
		fmt.Println(naming.Key(name))
	}
	// Output:
	// darkangel
	// darkangel
	// darkangel
	// rnoonllght
	// rnoonllght
}
