//go:build linux && with_kcp_over_tcp

package kcpovertcp

import (
	"context"
	"reflect"

	"github.com/sagernet/sing-box/schema"
)

// DescribeSchema implements schema.Describer for ClientOptions so that
// `sing-box schema` emits required fields and the mode enum directly.
func (o ClientOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	node := schema.StrictObject()
	if err := builder.FlattenStruct(node, reflect.TypeFor[ClientOptions]()); err != nil {
		return nil, err
	}
	applyCommonSchemaConstraints(node)
	node.Required = append(node.Required, "psk", "server_name", "server", "server_port")
	return node, nil
}

// DescribeSchema implements schema.Describer for ServerOptions so that
// `sing-box schema` emits required fields and the mode enum directly.
func (o ServerOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	node := schema.StrictObject()
	if err := builder.FlattenStruct(node, reflect.TypeFor[ServerOptions]()); err != nil {
		return nil, err
	}
	applyCommonSchemaConstraints(node)
	node.Required = append(node.Required, "psk", "server_name", "listen", "listen_port")
	return node, nil
}

func applyCommonSchemaConstraints(node *schema.Node) {
	node.Properties.Put("mode", schema.StringEnum("normal", "fast", "fast2", "fast3"))
}

// DescribeOptions gives both role variants together for standalone inspection.
func DescribeOptions(ctx context.Context) (*schema.Node, error) {
	builder := schema.NewBuilder(ctx)
	clientNode, err := (ClientOptions{}).DescribeSchema(builder)
	if err != nil {
		return nil, err
	}
	clientNode.Properties.Put("type", schema.StringConst(Type))
	clientNode.Properties.Put("tag", schema.StringNode())
	clientNode.Required = append([]string{"type"}, clientNode.Required...)

	serverNode, err := (ServerOptions{}).DescribeSchema(builder)
	if err != nil {
		return nil, err
	}
	serverNode.Properties.Put("type", schema.StringConst(Type))
	serverNode.Properties.Put("tag", schema.StringNode())
	serverNode.Required = append([]string{"type"}, serverNode.Required...)

	return schema.OneOf(clientNode, serverNode), nil
}
