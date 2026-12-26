/*
Copyright © 2026 Atom Pi <coder.atompi@gmail.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"
)

const (
	envPrefix          = "acapa"
	localConfigName    = "acapa.yaml"
	homeConfigName     = ".acapa.yaml"
	defaultAddr        = "127.0.0.1:8080"
	defaultDataDir     = "data"
	defaultMaxSizeText = "2GiB"
	keyMaxSize         = "upload.max_size"
)

type Config struct {
	Server struct {
		Addr string `mapstructure:"addr"`
	} `mapstructure:"server"`
	Data struct {
		Dir string `mapstructure:"dir"`
	} `mapstructure:"data"`
	Upload struct {
		MaxSize int64 `mapstructure:"max_size"`
	} `mapstructure:"upload"`
}

// DBPath is the SQLite file inside the data directory.
func (c *Config) DBPath() string {
	return filepath.Join(c.Data.Dir, "acapa.db")
}

// UploadsDir holds capture files that are queued or being parsed.
func (c *Config) UploadsDir() string {
	return filepath.Join(c.Data.Dir, "uploads")
}

// TmpDir holds uploads that are still being received.
func (c *Config) TmpDir() string {
	return filepath.Join(c.Data.Dir, "tmp")
}

// LibDir holds the threat intel libraries: MaxMind databases and indicator lists, read when the service starts.
func (c *Config) LibDir() string {
	return filepath.Join(c.Data.Dir, "lib")
}

// New returns a viper instance with environment binding and defaults applied.
// Precedence when reading values: Set, changed flags, environment, config file, defaults.
func New() *viper.Viper {
	v := viper.New()
	v.SetEnvPrefix(envPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	v.SetDefault("server.addr", defaultAddr)
	v.SetDefault("data.dir", defaultDataDir)
	v.SetDefault(keyMaxSize, defaultMaxSizeText)
	return v
}

// Load reads the config file when one is given or found in a default location, then builds the Config.
func Load(v *viper.Viper, configFile string) (*Config, error) {
	path, found, err := FindConfigFile(configFile)
	if err != nil {
		return nil, err
	}
	if found {
		v.SetConfigFile(path)
		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("read config file %s: %w", path, err)
		}
	}
	if text, ok := v.Get(keyMaxSize).(string); ok {
		n, err := ParseSize(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", keyMaxSize, err)
		}
		v.Set(keyMaxSize, n)
	}
	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	return &cfg, nil
}

// FindConfigFile returns the config file to load: configFile when set, otherwise
// ./acapa.yaml, otherwise $HOME/.acapa.yaml. found is false when none exists.
func FindConfigFile(configFile string) (path string, found bool, err error) {
	if configFile != "" {
		return configFile, true, nil
	}
	if _, err := os.Stat(localConfigName); err == nil {
		return localConfigName, true, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false, nil
	}
	path = filepath.Join(home, homeConfigName)
	if _, err := os.Stat(path); err == nil {
		return path, true, nil
	}
	return "", false, nil
}
