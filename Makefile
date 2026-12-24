TARGET := iphone:clang:latest:15.0
INSTALL_TARGET_PROCESSES = Walmart
ARCHS = arm64 arm64e
THEOS_PACKAGE_SCHEME ?= roothide

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = wmproxyhide

wmproxyhide_FILES = wmproxyhide.m
wmproxyhide_CFLAGS = -fobjc-arc -Wno-deprecated-declarations -Wno-unused-function -O2
wmproxyhide_FRAMEWORKS = Foundation CoreFoundation CFNetwork SystemConfiguration
wmproxyhide_LIBRARIES = substrate

include $(THEOS_MAKE_PATH)/tweak.mk
