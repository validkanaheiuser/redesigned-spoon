#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CFNetwork/CFNetwork.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <dlfcn.h>
#import <execinfo.h>
#import <string.h>

typedef void (*MSHookFunction_t)(void *sym, void *rep, void **orig);
static MSHookFunction_t g_MSHook = NULL;

static __thread int g_proxy_depth = 0;
static __thread BOOL g_proxy_hold = NO;

static const char *img_basename(const char *path) {
    if (!path) return "";
    const char *s = strrchr(path, '/');
    return s ? s + 1 : path;
}

static BOOL is_target_caller_image(const char *name) {
    if (!name || !name[0]) return NO;
    return (strstr(name, "TMX") != NULL ||
            strstr(name, "BehavioSec") != NULL ||
            strstr(name, "FraudForce") != NULL ||
            strstr(name, "PerimeterX") != NULL ||
            strstr(name, "Walmart") != NULL ||
            strstr(name, "wmprobe") != NULL);
}

static BOOL should_hide_proxy_for_stack(const void *ra) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr(ra, &info) && info.dli_fname) {
        if (is_target_caller_image(img_basename(info.dli_fname))) return YES;
    }

    void *frames[24];
    int n = backtrace(frames, 24);
    if (n > 24) n = 24;
    for (int i = 1; i < n; i++) {
        Dl_info fi;
        memset(&fi, 0, sizeof(fi));
        if (dladdr(frames[i], &fi) && fi.dli_fname) {
            const char *bn = img_basename(fi.dli_fname);
            if (is_target_caller_image(bn)) return YES;
        } else {
            // Anonymous / JIT / unmapped frame (e.g. TMX obfuscated stub)
            return YES;
        }
    }
    return NO;
}

static void pdebug(const char *msg) {
    NSString *p = [NSTemporaryDirectory() stringByAppendingPathComponent:@"wmproxyhide.log"];
    FILE *f = fopen(p.UTF8String, "a");
    if (f) {
        fprintf(f, "%s\n", msg);
        fclose(f);
    }
}

static BOOL enter_proxy_gate(const void *ra) {
    if (g_proxy_depth == 0) {
        g_proxy_hold = should_hide_proxy_for_stack(ra);
    }
    g_proxy_depth++;
    return g_proxy_hold;
}

static void leave_proxy_gate(void) {
    if (g_proxy_depth > 0 && --g_proxy_depth == 0) {
        g_proxy_hold = NO;
    }
}

static BOOL key_is_proxy(CFStringRef key) {
    if (!key || CFGetTypeID(key) != CFStringGetTypeID()) return NO;
    return CFStringFind(key, CFSTR("Proxies"), kCFCompareCaseInsensitive).location != kCFNotFound ||
           CFStringFind(key, CFSTR("Proxy"), kCFCompareCaseInsensitive).location != kCFNotFound;
}

static CFDictionaryRef (*orig_CFNetworkCopySystemProxySettings)(void) = NULL;
static CFDictionaryRef hook_CFNetworkCopySystemProxySettings(void) {
    BOOL hide = enter_proxy_gate(__builtin_return_address(0));
    pdebug(hide ? "CFNetworkCopySystemProxySettings: HIDE" : "CFNetworkCopySystemProxySettings: PASS");
    CFDictionaryRef r = hide ? (CFDictionaryRef)CFBridgingRetain(@{})
                             : orig_CFNetworkCopySystemProxySettings();
    leave_proxy_gate();
    return r;
}

static CFArrayRef (*orig_CFNetworkCopyProxiesForURL)(CFURLRef, CFDictionaryRef) = NULL;
static CFArrayRef hook_CFNetworkCopyProxiesForURL(CFURLRef url, CFDictionaryRef settings) {
    BOOL hide = enter_proxy_gate(__builtin_return_address(0));
    CFArrayRef r = hide ? (CFArrayRef)CFBridgingRetain(@[])
                        : orig_CFNetworkCopyProxiesForURL(url, settings);
    leave_proxy_gate();
    return r;
}

static CFDictionaryRef (*orig_SCDynamicStoreCopyProxies)(void *) = NULL;
static CFDictionaryRef hook_SCDynamicStoreCopyProxies(void *store) {
    BOOL hide = enter_proxy_gate(__builtin_return_address(0));
    CFDictionaryRef r = hide ? (CFDictionaryRef)CFBridgingRetain(@{})
                             : orig_SCDynamicStoreCopyProxies(store);
    leave_proxy_gate();
    return r;
}

static CFDictionaryRef (*orig_SCDynamicStoreCopyProxiesWithOptions)(void *, CFDictionaryRef) = NULL;
static CFDictionaryRef hook_SCDynamicStoreCopyProxiesWithOptions(void *store, CFDictionaryRef options) {
    BOOL hide = enter_proxy_gate(__builtin_return_address(0));
    pdebug(hide ? "SCDynamicStoreCopyProxiesWithOptions: HIDE" : "SCDynamicStoreCopyProxiesWithOptions: PASS");
    CFDictionaryRef r = hide ? (CFDictionaryRef)CFBridgingRetain(@{})
                             : orig_SCDynamicStoreCopyProxiesWithOptions(store, options);
    leave_proxy_gate();
    return r;
}

static CFPropertyListRef (*orig_SCDynamicStoreCopyValue)(void *, CFStringRef) = NULL;
static CFPropertyListRef hook_SCDynamicStoreCopyValue(void *store, CFStringRef key) {
    BOOL hide = enter_proxy_gate(__builtin_return_address(0));
    CFPropertyListRef r = (hide && key_is_proxy(key)) ? NULL : orig_SCDynamicStoreCopyValue(store, key);
    leave_proxy_gate();
    return r;
}

static CFPropertyListRef (*orig_CFPreferencesCopyValue)(CFStringRef, CFStringRef, CFStringRef, CFStringRef) = NULL;
static CFPropertyListRef hook_CFPreferencesCopyValue(CFStringRef key, CFStringRef app, CFStringRef user, CFStringRef host) {
    BOOL hide = enter_proxy_gate(__builtin_return_address(0));
    CFPropertyListRef r = (hide && key_is_proxy(key)) ? NULL : orig_CFPreferencesCopyValue(key, app, user, host);
    leave_proxy_gate();
    return r;
}

static CFPropertyListRef (*orig_CFPreferencesCopyAppValue)(CFStringRef, CFStringRef) = NULL;
static CFPropertyListRef hook_CFPreferencesCopyAppValue(CFStringRef key, CFStringRef app) {
    BOOL hide = enter_proxy_gate(__builtin_return_address(0));
    CFPropertyListRef r = (hide && key_is_proxy(key)) ? NULL : orig_CFPreferencesCopyAppValue(key, app);
    leave_proxy_gate();
    return r;
}

__attribute__((constructor))
static void wmproxyhide_init(void) {
    void *ms = dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (!ms) {
        void *h = dlopen("/usr/lib/libellekit.dylib", RTLD_NOW | RTLD_NOLOAD);
        if (!h) h = dlopen("/usr/lib/libellekit.dylib", RTLD_NOW);
        if (h) ms = dlsym(h, "MSHookFunction");
    }
    g_MSHook = (MSHookFunction_t)ms;
    pdebug("wmproxyhide_init start");
    if (!g_MSHook) { pdebug("g_MSHook NULL"); return; }

    void *cf = dlopen("/System/Library/Frameworks/CFNetwork.framework/CFNetwork", RTLD_NOW);
    void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_NOW);
    void *coref = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_NOW);

    struct { void *hdl; const char *sym; void *rep; void **orig; } hooks[] = {
        { cf, "CFNetworkCopySystemProxySettings", (void *)hook_CFNetworkCopySystemProxySettings, (void **)&orig_CFNetworkCopySystemProxySettings },
        { cf, "CFNetworkCopyProxiesForURL", (void *)hook_CFNetworkCopyProxiesForURL, (void **)&orig_CFNetworkCopyProxiesForURL },
        { sc, "SCDynamicStoreCopyProxies", (void *)hook_SCDynamicStoreCopyProxies, (void **)&orig_SCDynamicStoreCopyProxies },
        { sc, "SCDynamicStoreCopyProxiesWithOptions", (void *)hook_SCDynamicStoreCopyProxiesWithOptions, (void **)&orig_SCDynamicStoreCopyProxiesWithOptions },
        { sc, "SCDynamicStoreCopyValue", (void *)hook_SCDynamicStoreCopyValue, (void **)&orig_SCDynamicStoreCopyValue },
        { coref, "CFPreferencesCopyValue", (void *)hook_CFPreferencesCopyValue, (void **)&orig_CFPreferencesCopyValue },
        { coref, "CFPreferencesCopyAppValue", (void *)hook_CFPreferencesCopyAppValue, (void **)&orig_CFPreferencesCopyAppValue }
    };
    for (size_t i = 0; i < sizeof(hooks)/sizeof(hooks[0]); i++) {
        void *p = hooks[i].hdl ? dlsym(hooks[i].hdl, hooks[i].sym) : NULL;
        if (!p) p = dlsym(RTLD_DEFAULT, hooks[i].sym);
        if (p) g_MSHook(p, hooks[i].rep, hooks[i].orig);
    }
}
