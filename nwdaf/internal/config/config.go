// Package config loads nwdafcfg.yaml.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Configuration struct {
		SBI struct {
			BindingIPv4 string `yaml:"bindingIPv4"`
			Port        int    `yaml:"port"`
		} `yaml:"sbi"`
		Token     string `yaml:"token"`
		MLService string `yaml:"mlService"`
		MongoDB   struct {
			URL            string `yaml:"url"`
			Name           string `yaml:"name"`
			RetentionHours int    `yaml:"retentionHours"`
		} `yaml:"mongodb"`
		Timescale struct {
			URL string `yaml:"url"`
		} `yaml:"timescale"`
	} `yaml:"configuration"`
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	k := &c.Configuration
	for name, field := range map[string]*string{
		"UETRUST_BIND":          &k.SBI.BindingIPv4,
		"UETRUST_TOKEN":         &k.Token,
		"UETRUST_ML_URL":        &k.MLService,
		"UETRUST_MONGO_URL":     &k.MongoDB.URL,
		"UETRUST_TIMESCALE_URL": &k.Timescale.URL,
	} {
		if v := os.Getenv(name); v != "" {
			*field = v
		}
	}
	return &c, c.validate()
}

func (c *Config) validate() error {
	k := c.Configuration
	ip := net.ParseIP(k.SBI.BindingIPv4)
	switch {
	case ip == nil:
		return fmt.Errorf("sbi.bindingIPv4 %q is not an IP address", k.SBI.BindingIPv4)
	case k.SBI.Port < 1 || k.SBI.Port > 65535:
		return fmt.Errorf("sbi.port %d is out of range", k.SBI.Port)
	case k.MLService == "":
		return errors.New("mlService is required")
	case k.MongoDB.URL == "" || k.MongoDB.Name == "":
		return errors.New("mongodb.url and mongodb.name are required")
	case k.MongoDB.RetentionHours < 1:
		return errors.New("mongodb.retentionHours must be at least 1")
	case !ip.IsLoopback() && k.Token == "":
		return errors.New("a token is required to listen on a non-loopback address")
	}
	return nil
}
