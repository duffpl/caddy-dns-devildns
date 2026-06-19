package devildns

import (
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

func init() {
	caddy.RegisterModule(Provider{})
}

// CaddyModule returns the Caddy module information.
func (Provider) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "dns.providers.devildns",
		New: func() caddy.Module { return &Provider{} },
	}
}

// Provision resolves any placeholders (e.g. {env.DEVILDNS_TOKEN}) in the
// configured fields.
func (p *Provider) Provision(ctx caddy.Context) error {
	repl := caddy.NewReplacer()
	p.Endpoint = repl.ReplaceAll(p.Endpoint, "")
	p.Token = repl.ReplaceAll(p.Token, "")
	p.Zone = repl.ReplaceAll(p.Zone, "")
	return nil
}

// UnmarshalCaddyfile parses the provider config from Caddyfile tokens. Forms:
//
//	dns devildns <token>
//
//	dns devildns {
//	    endpoint <url>
//	    token    <token>
//	    zone     <apex>   # optional
//	}
func (p *Provider) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		// Optional inline token: `devildns <token>`.
		if d.NextArg() {
			p.Token = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		}
		for nesting := d.Nesting(); d.NextBlock(nesting); {
			switch d.Val() {
			case "endpoint":
				if !d.NextArg() {
					return d.ArgErr()
				}
				p.Endpoint = d.Val()
			case "token":
				if p.Token != "" {
					return d.Err("token specified twice (inline and in block)")
				}
				if !d.NextArg() {
					return d.ArgErr()
				}
				p.Token = d.Val()
			case "zone":
				if !d.NextArg() {
					return d.ArgErr()
				}
				p.Zone = d.Val()
			default:
				return d.Errf("unrecognized subdirective '%s'", d.Val())
			}
		}
	}
	if p.Endpoint == "" {
		return d.Err("missing endpoint")
	}
	if p.Token == "" {
		return d.Err("missing token")
	}
	return nil
}

// Interface guards.
var (
	_ caddy.Module          = (*Provider)(nil)
	_ caddy.Provisioner     = (*Provider)(nil)
	_ caddyfile.Unmarshaler = (*Provider)(nil)
)
