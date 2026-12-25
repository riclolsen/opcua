package server

import (
	"sync"
	"testing"

	"github.com/gopcua/opcua/ua"
)

// An application changes values while client requests and monitored items
// read them. Meaningful under -race.
func TestNodeAttributesCanBeSetWhileRead(t *testing.T) {
	n := NewVariableNode(ua.NewStringNodeID(1, "v"), "v", float64(0))

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 1000 {
			v := DataValueFromValue(float64(i))
			if err := n.SetAttribute(ua.AttributeIDValue, v); err != nil {
				t.Error(err)
				return
			}
			n.SetAttribute(ua.AttributeIDDescription, v)
		}
	}()
	go func() {
		defer wg.Done()
		for range 1000 {
			n.Attribute(ua.AttributeIDValue)
			n.Attribute(ua.AttributeIDDescription)
			n.Value()
			n.DisplayName()
		}
	}()
	wg.Wait()

	a, err := n.Attribute(ua.AttributeIDValue)
	if err != nil || a.Value.Value.Value() != float64(999) {
		t.Fatalf("last value not kept: %v %v", a, err)
	}
}
