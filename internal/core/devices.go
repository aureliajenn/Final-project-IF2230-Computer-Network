package core

type Host struct {
	*Node
}

func NewHost(name string) *Host {
	return &Host{Node: NewNode(name, NodeTypeHost)}
}

type Switch struct {
	*Node
}

func NewSwitch(name string) *Switch {
	return &Switch{Node: NewNode(name, NodeTypeSwitch)}
}

type Router struct {
	*Node
}

func NewRouter(name string) *Router {
	return &Router{Node: NewNode(name, NodeTypeRouter)}
}