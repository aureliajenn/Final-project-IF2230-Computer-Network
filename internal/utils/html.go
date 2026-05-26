package utils

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"magi-system/internal/core"
)

//go:embed template.html
var htmlTemplate string

//go:embed pc.png
var hostPNG []byte

//go:embed router.png
var routerPNG []byte

//go:embed switch.png
var switchPNG []byte

type nodeJSON struct {
	ID    string  `json:"id"`
	Type  string  `json:"type"`
	Label string  `json:"label"`
	Info  string  `json:"info"`
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
}

type edgeJSON struct {
	ID    string `json:"id"`
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label"`
}

type topoData struct {
	NodeCount int        `json:"nodeCount"`
	LinkCount int        `json:"linkCount"`
	Nodes     []nodeJSON `json:"nodes"`
	Edges     []edgeJSON `json:"edges"`
}

func GenerateHTML(nodes []*core.Node, links []*core.Link) string {
	nd := buildNodes(nodes)
	ed := buildEdges(links)
	data := topoData{
		NodeCount: len(nodes),
		LinkCount: len(links),
		Nodes:     nd,
		Edges:     ed,
	}
	b, _ := json.Marshal(data)

	hostB64 := "data:image/png;base64," + base64.StdEncoding.EncodeToString(hostPNG)
	routerB64 := "data:image/png;base64," + base64.StdEncoding.EncodeToString(routerPNG)
	switchB64 := "data:image/png;base64," + base64.StdEncoding.EncodeToString(switchPNG)

	result := strings.Replace(htmlTemplate, "__TOPO__", string(b), 1)
	result = strings.Replace(result, "__IMG_HOST__", hostB64, 1)
	result = strings.Replace(result, "__IMG_ROUTER__", routerB64, 1)
	result = strings.Replace(result, "__IMG_SWITCH__", switchB64, 1)
	return result
}

func buildNodes(nodes []*core.Node) []nodeJSON {
	n := len(nodes)
	result := make([]nodeJSON, 0, n)
	for i, node := range nodes {
		x, y := circularPos(i, n)
		result = append(result, nodeJSON{
			ID:    node.Name,
			Type:  string(node.Type),
			Label: node.Name,
			Info:  nodeInfo(node),
			X:     x,
			Y:     y,
		})
	}
	return result
}

func circularPos(i, n int) (float64, float64) {
	if n == 1 {
		return 500, 400
	}
	r := 260.0
	if n > 8 {
		r = float64(n) * 38
	}
	angle := 2*math.Pi*float64(i)/float64(n) - math.Pi/2
	return math.Round(500+r*math.Cos(angle)), math.Round(400+r*math.Sin(angle))
}

func nodeInfo(node *core.Node) string {
	switch node.Type {
	case core.NodeTypeHost:
		if h, ok := node.Device.(*core.Host); ok && h.IPAddress != "" {
			return h.IPAddress
		}
	case core.NodeTypeRouter:
		if r, ok := node.Device.(*core.Router); ok {
			for _, cfg := range r.RouterInterfaces {
				if cfg.IPAddress != "" {
					return cfg.IPAddress
				}
			}
		}
	case core.NodeTypeSwitch:
		if sw, ok := node.Device.(*core.Switch); ok {
			return fmt.Sprintf("%d ports", sw.NumPorts)
		}
	}
	return ""
}

func buildEdges(links []*core.Link) []edgeJSON {
	result := make([]edgeJSON, 0, len(links))
	for i, lnk := range links {
		if lnk.EndpointA == nil || lnk.EndpointB == nil {
			continue
		}
		label := fmt.Sprintf("%dms  MTU=%d", lnk.DelayMs, lnk.GetMTU())
		result = append(result, edgeJSON{
			ID:    fmt.Sprintf("e%d", i),
			From:  lnk.EndpointA.OwnerName,
			To:    lnk.EndpointB.OwnerName,
			Label: label,
		})
	}
	return result
}
