package cidr_test

import (
	"fmt"

	"github.com/mshumayl/cidr-checkr/cidr"
)

func ExampleParse() {
	b, hostBits, err := cidr.Parse("10.0.0.5/8")
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(b, hostBits)
	fmt.Println(b.First(), "-", b.Last())
	fmt.Println(b.Addresses(), "addresses,", b.UsableHosts(), "usable hosts")
	// Output:
	// 10.0.0.0/8 true
	// 10.0.0.0 - 10.255.255.255
	// 16777216 addresses, 16777214 usable hosts
}

func ExampleOverlaps() {
	var blocks []cidr.Block
	for _, s := range []string{"10.1.0.0/16", "192.168.0.0/16", "10.0.0.0/8"} {
		b, _, err := cidr.Parse(s)
		if err != nil {
			fmt.Println(err)
			return
		}
		blocks = append(blocks, b)
	}
	for _, o := range cidr.Overlaps(blocks) {
		fmt.Printf("%v contains %v\n", blocks[o.A], blocks[o.B])
	}
	// Output:
	// 10.0.0.0/8 contains 10.1.0.0/16
}
