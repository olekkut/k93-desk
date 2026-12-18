# K93Desk v1.3.0 - Universal Multi-Protocol Remote Desktop & Wireless Monitor Appliance
# Target: Apple iPad 2 (iPad2,4, armv7, iOS 8.4.1, 1024x768 1x IPS LCD)

K93_APP_NAME         := K93Desk
K93_APP_PKG          := org.olekkut.k93desk
K93_APP_VERSION      := 1.3.0
K93_KIT_DIR          ?= $(HOME)/work/k93-appliance-kit
K93_DEB_OUT_DIR      := $(HOME)/k93a-out/k93-desk

K93_USE_MBEDTLS      := 1
K93_USE_GLES2        := 1
K93_USE_VIDEOTOOLBOX := 1
K93_USE_AUDIO_MIDI   := 1
K93_USE_TELEMETRY    := 1
K93_USE_SECRET_STORE := 1
K93_USE_DISCOVERY    := 1
K93_USE_YYJSON       := 1
K93_USE_MINIZ        := 1
K93_USE_VTERM        := 0
K93_USE_MD4C         := 0

# Explicit recursive discovery covering src/core, src/backends/*, src/app, and src/ui
K93_APP_SRCS         := $(sort \
                        $(wildcard src/*.c src/*/*.c src/*/*/*.c) \
                        $(wildcard src/*.m src/*/*.m src/*/*/*.m))
K93_APP_INCLUDES     := -Isrc

include $(K93_KIT_DIR)/make/k93kit.mk

.PHONY: icons
icons:
	python3 resources/generate_icons.py
