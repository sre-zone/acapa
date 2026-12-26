.PHONY: build test vet run web web-install dev libs clean

# 威胁情报库放在 acapa 数据目录下的 lib/（默认 bin/data/lib）；访问 GitHub 或 PhishTank 需要代理时 make libs PROXY=http://127.0.0.1:10811
LIBDIR ?= bin/data/lib
PROXY ?=
GEOIP_RELEASE ?= https://raw.githubusercontent.com/Loyalsoldier/geoip/release
# PhishTank 只对带应用标识的 User-Agent 返回 CSV
IOC_LIST ?= https://data.phishtank.com/data/online-valid.csv
USER_AGENT ?= acapa/1.0
LIBRARIES := GeoLite2-Country.mmdb:$(GEOIP_RELEASE)/GeoLite2-Country.mmdb \
	GeoLite2-ASN.mmdb:$(GEOIP_RELEASE)/GeoLite2-ASN.mmdb \
	online-valid.csv:$(IOC_LIST)
CURL_PROXY := $(if $(PROXY),--proxy $(PROXY),)
CURL := curl -fsSL --retry 3 --retry-delay 2 -A "$(USER_AGENT)" $(CURL_PROXY)

build: web
	mkdir -p bin
	go build -o bin/acapa .
	cp config.yaml bin/config.yaml

test: web-install
	go test ./...
	cd web && pnpm test

vet:
	go vet ./...

web-install:
	cd web && pnpm install --frozen-lockfile

web: web-install
	cd web && pnpm build

run:
	go run . serve

dev:
	@go run . serve & \
	server=$$!; \
	cd web && pnpm dev; \
	status=$$?; \
	kill $$server 2>/dev/null; \
	exit $$status

# 下载威胁情报库。每个文件先下到以 "." 开头的临时文件（acapa 不读隐藏文件），确认格式无误后才替换旧文件；
# 库在 acapa 启动时读取，下载后需重启。
libs:
	@mkdir -p "$(LIBDIR)"
	@set -e; for item in $(LIBRARIES); do \
		file=$${item%%:*}; url=$${item#*:}; part="$(LIBDIR)/.$$file.part"; dest="$(LIBDIR)/$$file"; \
		echo "download $$file"; \
		$(CURL) -o "$$part" "$$url"; \
		case "$$file" in \
			*.mmdb) tail -c 131072 "$$part" | grep -aqF 'MaxMind.com' \
				|| { echo "libs: $$file is not a MaxMind database; not saved" >&2; exit 1; } ;; \
			*) { [ -s "$$part" ] && ! head -c 4096 "$$part" | grep -qiE '^[[:space:]]*(<!doctype html|<html)'; } \
				|| { echo "libs: $$file is empty or a web page; not saved" >&2; exit 1; } ;; \
		esac; \
		mv "$$part" "$$dest"; \
		echo "  $$(du -h "$$dest" | cut -f1)  $$dest"; \
	done
	@echo "restart acapa to read the libraries"

clean:
	rm -rf bin
