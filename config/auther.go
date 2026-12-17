package config

import "fmt"

// ValidateAutherReferences checks references against the authers defined in c.
func (c *Config) ValidateAutherReferences() error {
	authers := make(map[string]struct{}, len(c.Authers))
	for _, auther := range c.Authers {
		if auther != nil {
			authers[auther.Name] = struct{}{}
		}
	}
	exists := func(name string) bool {
		_, ok := authers[name]
		return ok
	}
	if c.API != nil {
		if err := validateAutherNames(exists, c.API.Auther); err != nil {
			return fmt.Errorf("api: %w", err)
		}
	}
	if c.Metrics != nil {
		if err := validateAutherNames(exists, c.Metrics.Auther); err != nil {
			return fmt.Errorf("metrics: %w", err)
		}
	}
	for _, svc := range c.Services {
		if svc == nil {
			continue
		}
		if err := svc.ValidateAutherReferences(exists); err != nil {
			return err
		}
	}
	return nil
}

// ValidateAutherReferences checks the listener and handler auther names.
func (c *ServiceConfig) ValidateAutherReferences(exists func(string) bool) error {
	if c.Listener != nil {
		if err := validateAutherNames(exists, append([]string{c.Listener.Auther}, c.Listener.Authers...)...); err != nil {
			return fmt.Errorf("service %q listener: %w", c.Name, err)
		}
	}
	if c.Handler != nil {
		if err := validateAutherNames(exists, append([]string{c.Handler.Auther}, c.Handler.Authers...)...); err != nil {
			return fmt.Errorf("service %q handler: %w", c.Name, err)
		}
	}
	return nil
}

func validateAutherNames(exists func(string) bool, names ...string) error {
	for _, name := range names {
		if name != "" && !exists(name) {
			return fmt.Errorf("auther %q not found", name)
		}
	}
	return nil
}
