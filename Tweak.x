#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CFNetwork/CFNetwork.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <WebKit/WebKit.h>
#import <substrate.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <execinfo.h>
#import <string.h>
#import <unistd.h>
#import <fcntl.h>
#import <pthread.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <poll.h>
#import <errno.h>

static __thread int g_proxy_depth = 0;
static __thread BOOL g_proxy_hold = NO;
static __thread int g_in_netlog = 0;

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_log_fd = -1;
static int g_live_sock = -1;
static dispatch_queue_t g_live_queue = nil;

static NSString *live_host(void) {
    static NSString *host = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSString *cfg = [NSString stringWithContentsOfFile:@"/var/tmp/wmproxy_live.txt"
                                                  encoding:NSUTF8StringEncoding
                                                     error:nil];
        cfg = [cfg stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        host = cfg.length ? cfg : @"192.168.1.233";
    });
    return host;
}

static int connect_live_socket(const char *ip, uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_len = sizeof(sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &sin.sin_addr) != 1) {
        close(fd);
        return -1;
    }

    int rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc != 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, 250);
        if (pr <= 0 || !(pfd.revents & POLLOUT)) {
            close(fd);
            return -1;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            close(fd);
            return -1;
        }
    }

    if (flags >= 0) fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int no_sigpipe = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
    return fd;
}

static void send_live_line(NSData *lineData) {
    if (!lineData.length || !g_live_queue) return;
    dispatch_async(g_live_queue, ^{
        if (g_live_sock < 0) {
            g_live_sock = connect_live_socket(live_host().UTF8String, 9988);
        }
        if (g_live_sock < 0) return;

        const uint8_t *ptr = (const uint8_t *)lineData.bytes;
        size_t rem = lineData.length;
        while (rem > 0) {
            ssize_t w = send(g_live_sock, ptr, rem, 0);
            if (w <= 0) {
                close(g_live_sock);
                g_live_sock = -1;
                return;
            }
            ptr += w;
            rem -= (size_t)w;
        }
    });
}

static void net_log(NSString *kind, NSDictionary *data) {
    if (!kind || g_in_netlog) return;
    g_in_netlog = 1;
    @try {
        NSDictionary *entry = @{
            @"kind": kind,
            @"ts": @((long long)([[NSDate date] timeIntervalSince1970] * 1000.0)),
            @"pid": @(getpid()),
            @"data": data ?: @{}
        };
        if ([NSJSONSerialization isValidJSONObject:entry]) {
            NSError *err = nil;
            NSData *json = [NSJSONSerialization dataWithJSONObject:entry options:0 error:&err];
            if (json) {
                NSMutableData *line = [NSMutableData dataWithCapacity:json.length + 1];
                [line appendData:json];
                [line appendBytes:"\n" length:1];

                pthread_mutex_lock(&g_log_lock);
                if (g_log_fd < 0) {
                    NSString *p = [NSTemporaryDirectory() stringByAppendingPathComponent:@"wmproxyhide_net.jsonl"];
                    g_log_fd = open(p.UTF8String, O_WRONLY | O_CREAT | O_APPEND, 0644);
                }
                if (g_log_fd >= 0) {
                    write(g_log_fd, line.bytes, line.length);
                }
                pthread_mutex_unlock(&g_log_lock);

                send_live_line(line);
            }
        }
    } @catch (NSException *ex) {
        (void)ex;
    }
    g_in_netlog = 0;
}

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

// --- HTTP Request / Payload / Header / Response Capture ---

static BOOL is_static_media_url(NSString *url) {
    if (!url.length) return YES;
    NSString *low = url.lowercaseString;
    if ([low containsString:@"walmartimages.com"] &&
        ([low containsString:@".png"] || [low containsString:@".jpg"] ||
         [low containsString:@".jpeg"] || [low containsString:@".webp"] ||
         [low containsString:@".gif"])) {
        return YES;
    }
    return NO;
}

static NSDictionary *sanitize_headers(NSDictionary *hdrs) {
    if (![hdrs isKindOfClass:[NSDictionary class]]) return @{};
    NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:hdrs.count];
    [hdrs enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
        NSString *ks = [k isKindOfClass:[NSString class]] ? k : [k description];
        NSString *vs = [v isKindOfClass:[NSString class]] ? v : [v description];
        if (ks && vs) out[ks] = vs;
    }];
    return out;
}

static NSString *cookies_for_url(NSURL *url) {
    if (!url) return @"";
    @try {
        NSArray<NSHTTPCookie *> *cookies = [[NSHTTPCookieStorage sharedHTTPCookieStorage] cookiesForURL:url];
        if (!cookies.count) return @"";
        NSMutableArray *parts = [NSMutableArray arrayWithCapacity:cookies.count];
        for (NSHTTPCookie *c in cookies) {
            if (c.name.length) {
                [parts addObject:[NSString stringWithFormat:@"%@=%@", c.name, c.value ?: @""]];
            }
        }
        return [parts componentsJoinedByString:@"; "];
    } @catch (NSException *ex) {
        return @"";
    }
}

static NSDictionary *encode_body_info(NSData *data, NSUInteger maxBytes) {
    if (!data || data.length == 0) {
        return @{@"len": @(0), @"body": @"", @"encoding": @"empty"};
    }
    NSUInteger cap = data.length > maxBytes ? maxBytes : data.length;
    NSString *s = [[NSString alloc] initWithBytes:data.bytes length:cap encoding:NSUTF8StringEncoding];
    if (s) {
        return @{@"len": @(data.length), @"body": s, @"encoding": @"utf8"};
    }
    NSData *slice = (cap == data.length) ? data : [data subdataWithRange:NSMakeRange(0, cap)];
    return @{
        @"len": @(data.length),
        @"body": [slice base64EncodedStringWithOptions:0] ?: @"",
        @"encoding": @"base64"
    };
}

static void log_url_request(NSString *selName, NSURLRequest *req, NSData *extraBody, NSDictionary *sessionHeaders) {
    if (!req || !req.URL) return;
    NSString *url = req.URL.absoluteString ?: @"";
    if (is_static_media_url(url)) return;

    NSMutableDictionary *mergedHeaders = [NSMutableDictionary dictionary];
    if ([sessionHeaders isKindOfClass:[NSDictionary class]]) {
        [mergedHeaders addEntriesFromDictionary:sanitize_headers(sessionHeaders)];
    }
    [mergedHeaders addEntriesFromDictionary:sanitize_headers(req.allHTTPHeaderFields)];

    NSData *body = extraBody ?: req.HTTPBody;
    NSDictionary *bodyInfo = encode_body_info(body, 262144);
    net_log(@"http_req", @{
        @"sel": selName ?: @"",
        @"method": req.HTTPMethod ?: @"GET",
        @"url": url,
        @"headers": mergedHeaders,
        @"cookies": cookies_for_url(req.URL),
        @"body_len": bodyInfo[@"len"],
        @"body_enc": bodyInfo[@"encoding"],
        @"body": bodyInfo[@"body"],
        @"has_stream": @(req.HTTPBodyStream != nil)
    });
}

static void log_url_response(NSString *url, NSURLResponse *resp, NSData *data, NSError *err) {
    if (!url.length || is_static_media_url(url)) return;
    NSInteger status = 0;
    NSDictionary *hdrs = @{};
    if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
        status = hr.statusCode;
        hdrs = sanitize_headers(hr.allHeaderFields);
    }
    NSDictionary *bodyInfo = encode_body_info(data, 262144);
    net_log(@"http_resp", @{
        @"url": url,
        @"status": @(status),
        @"error": err ? (err.localizedDescription ?: @"err") : @"",
        @"headers": hdrs,
        @"body_len": bodyInfo[@"len"],
        @"body_enc": bodyInfo[@"encoding"],
        @"body": bodyInfo[@"body"]
    });
}

static NSDictionary *session_additional_headers(id session) {
    @try {
        if ([session respondsToSelector:@selector(configuration)]) {
            NSURLSessionConfiguration *cfg = [session configuration];
            return cfg.HTTPAdditionalHeaders;
        }
    } @catch (NSException *ex) {}
    return nil;
}

typedef void (^NSDataTaskCH)(NSData * _Nullable data, NSURLResponse * _Nullable response, NSError * _Nullable error);
typedef void (^NSDownloadTaskCH)(NSURL * _Nullable location, NSURLResponse * _Nullable response, NSError * _Nullable error);

static id (*orig_dataTask)(id, SEL, NSURLRequest *) = NULL;
static id hook_dataTask(id self, SEL _cmd, NSURLRequest *req) {
    log_url_request(@"dataTaskWithRequest:", req, nil, session_additional_headers(self));
    return orig_dataTask(self, _cmd, req);
}

static id (*orig_dataTaskURL)(id, SEL, NSURL *) = NULL;
static id hook_dataTaskURL(id self, SEL _cmd, NSURL *url) {
    if (url) log_url_request(@"dataTaskWithURL:", [NSURLRequest requestWithURL:url], nil, session_additional_headers(self));
    return orig_dataTaskURL(self, _cmd, url);
}

static id (*orig_dataTaskCH)(id, SEL, NSURLRequest *, id) = NULL;
static id hook_dataTaskCH(id self, SEL _cmd, NSURLRequest *req, id ch) {
    log_url_request(@"dataTaskWithRequest:completionHandler:", req, nil, session_additional_headers(self));
    if (!ch || !req.URL || is_static_media_url(req.URL.absoluteString)) {
        return orig_dataTaskCH(self, _cmd, req, ch);
    }
    NSString *u = [req.URL.absoluteString copy];
    NSDataTaskCH origBlock = [ch copy];
    NSDataTaskCH wrapped = ^(NSData *data, NSURLResponse *resp, NSError *err) {
        log_url_response(u, resp, data, err);
        origBlock(data, resp, err);
    };
    return orig_dataTaskCH(self, _cmd, req, wrapped);
}

static id (*orig_dataTaskURLCH)(id, SEL, NSURL *, id) = NULL;
static id hook_dataTaskURLCH(id self, SEL _cmd, NSURL *url, id ch) {
    if (url) log_url_request(@"dataTaskWithURL:completionHandler:", [NSURLRequest requestWithURL:url], nil, session_additional_headers(self));
    if (!ch || !url || is_static_media_url(url.absoluteString)) {
        return orig_dataTaskURLCH(self, _cmd, url, ch);
    }
    NSString *u = [url.absoluteString copy];
    NSDataTaskCH origBlock = [ch copy];
    NSDataTaskCH wrapped = ^(NSData *data, NSURLResponse *resp, NSError *err) {
        log_url_response(u, resp, data, err);
        origBlock(data, resp, err);
    };
    return orig_dataTaskURLCH(self, _cmd, url, wrapped);
}

static id (*orig_uploadData)(id, SEL, NSURLRequest *, NSData *) = NULL;
static id hook_uploadData(id self, SEL _cmd, NSURLRequest *req, NSData *data) {
    log_url_request(@"uploadTaskWithRequest:fromData:", req, data, session_additional_headers(self));
    return orig_uploadData(self, _cmd, req, data);
}

static id (*orig_uploadDataCH)(id, SEL, NSURLRequest *, NSData *, id) = NULL;
static id hook_uploadDataCH(id self, SEL _cmd, NSURLRequest *req, NSData *data, id ch) {
    log_url_request(@"uploadTaskWithRequest:fromData:completionHandler:", req, data, session_additional_headers(self));
    if (!ch || !req.URL || is_static_media_url(req.URL.absoluteString)) {
        return orig_uploadDataCH(self, _cmd, req, data, ch);
    }
    NSString *u = [req.URL.absoluteString copy];
    NSDataTaskCH origBlock = [ch copy];
    NSDataTaskCH wrapped = ^(NSData *rdata, NSURLResponse *resp, NSError *err) {
        log_url_response(u, resp, rdata, err);
        origBlock(rdata, resp, err);
    };
    return orig_uploadDataCH(self, _cmd, req, data, wrapped);
}

static id (*orig_dlTask)(id, SEL, NSURLRequest *) = NULL;
static id hook_dlTask(id self, SEL _cmd, NSURLRequest *req) {
    log_url_request(@"downloadTaskWithRequest:", req, nil, session_additional_headers(self));
    return orig_dlTask(self, _cmd, req);
}

static id (*orig_dlTaskCH)(id, SEL, NSURLRequest *, id) = NULL;
static id hook_dlTaskCH(id self, SEL _cmd, NSURLRequest *req, id ch) {
    log_url_request(@"downloadTaskWithRequest:completionHandler:", req, nil, session_additional_headers(self));
    if (!ch || !req.URL || is_static_media_url(req.URL.absoluteString)) {
        return orig_dlTaskCH(self, _cmd, req, ch);
    }
    NSString *u = [req.URL.absoluteString copy];
    NSDownloadTaskCH origBlock = [ch copy];
    NSDownloadTaskCH wrapped = ^(NSURL *loc, NSURLResponse *resp, NSError *err) {
        log_url_response(u, resp, nil, err);
        origBlock(loc, resp, err);
    };
    return orig_dlTaskCH(self, _cmd, req, wrapped);
}

static id (*orig_wk_load)(id, SEL, NSURLRequest *) = NULL;
static id hook_wk_load(id self, SEL _cmd, NSURLRequest *req) {
    NSString *ua = @"";
    @try { ua = [self valueForKey:@"customUserAgent"] ?: @""; } @catch (NSException *e) {}
    net_log(@"wk_load", @{
        @"url": req.URL.absoluteString ?: @"",
        @"headers": sanitize_headers(req.allHTTPHeaderFields),
        @"customUA": ua
    });
    return orig_wk_load(self, _cmd, req);
}

static CFReadStreamRef (*orig_CFReadStreamCreateForHTTPRequest)(CFAllocatorRef, CFHTTPMessageRef) = NULL;
static CFReadStreamRef hook_CFReadStreamCreateForHTTPRequest(CFAllocatorRef alloc, CFHTTPMessageRef req) {
    if (req && !g_in_netlog) {
        @try {
            CFURLRef urlRef = CFHTTPMessageCopyRequestURL(req);
            CFStringRef methodRef = CFHTTPMessageCopyRequestMethod(req);
            CFDictionaryRef hdrRef = CFHTTPMessageCopyAllHeaderFields(req);
            CFDataRef bodyRef = CFHTTPMessageCopyBody(req);
            NSString *urlStr = urlRef ? ((__bridge NSURL *)urlRef).absoluteString : @"";
            if (urlStr.length && !is_static_media_url(urlStr)) {
                NSDictionary *bodyInfo = encode_body_info((__bridge NSData *)bodyRef, 262144);
                net_log(@"cf_http_req", @{
                    @"method": methodRef ? (__bridge NSString *)methodRef : @"GET",
                    @"url": urlStr,
                    @"headers": sanitize_headers((__bridge NSDictionary *)hdrRef),
                    @"body_len": bodyInfo[@"len"],
                    @"body_enc": bodyInfo[@"encoding"],
                    @"body": bodyInfo[@"body"]
                });
            }
            if (urlRef) CFRelease(urlRef);
            if (methodRef) CFRelease(methodRef);
            if (hdrRef) CFRelease(hdrRef);
            if (bodyRef) CFRelease(bodyRef);
        } @catch (NSException *ex) {}
    }
    return orig_CFReadStreamCreateForHTTPRequest(alloc, req);
}

%ctor {
    g_live_queue = dispatch_queue_create("com.wallmark.wmproxyhide.live", DISPATCH_QUEUE_SERIAL);
    pdebug("wmproxyhide_init start (Tweak.x %ctor)");
    net_log(@"init", @{@"pid": @(getpid()), @"live_host": live_host(), @"live_port": @(9988)});

    void *cf = dlopen("/System/Library/Frameworks/CFNetwork.framework/CFNetwork", RTLD_NOW);
    void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_NOW);
    void *coref = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_NOW);

    struct { void *hdl; const char *sym; void *rep; void **orig; } hooks[] = {
        { cf, "CFNetworkCopySystemProxySettings", (void *)hook_CFNetworkCopySystemProxySettings, (void **)&orig_CFNetworkCopySystemProxySettings },
        { cf, "CFNetworkCopyProxiesForURL", (void *)hook_CFNetworkCopyProxiesForURL, (void **)&orig_CFNetworkCopyProxiesForURL },
        { cf, "CFReadStreamCreateForHTTPRequest", (void *)hook_CFReadStreamCreateForHTTPRequest, (void **)&orig_CFReadStreamCreateForHTTPRequest },
        { sc, "SCDynamicStoreCopyProxies", (void *)hook_SCDynamicStoreCopyProxies, (void **)&orig_SCDynamicStoreCopyProxies },
        { sc, "SCDynamicStoreCopyProxiesWithOptions", (void *)hook_SCDynamicStoreCopyProxiesWithOptions, (void **)&orig_SCDynamicStoreCopyProxiesWithOptions },
        { sc, "SCDynamicStoreCopyValue", (void *)hook_SCDynamicStoreCopyValue, (void **)&orig_SCDynamicStoreCopyValue },
        { coref, "CFPreferencesCopyValue", (void *)hook_CFPreferencesCopyValue, (void **)&orig_CFPreferencesCopyValue },
        { coref, "CFPreferencesCopyAppValue", (void *)hook_CFPreferencesCopyAppValue, (void **)&orig_CFPreferencesCopyAppValue }
    };
    for (size_t i = 0; i < sizeof(hooks)/sizeof(hooks[0]); i++) {
        void *p = hooks[i].hdl ? dlsym(hooks[i].hdl, hooks[i].sym) : NULL;
        if (!p) p = dlsym(RTLD_DEFAULT, hooks[i].sym);
        if (p) MSHookFunction(p, hooks[i].rep, hooks[i].orig);
    }

    Class sessCls = objc_getClass("NSURLSession");
    if (sessCls) {
        Method m1 = class_getInstanceMethod(sessCls, @selector(dataTaskWithRequest:));
        if (m1) orig_dataTask = (id (*)(id, SEL, NSURLRequest *))method_setImplementation(m1, (IMP)hook_dataTask);
        Method m1u = class_getInstanceMethod(sessCls, @selector(dataTaskWithURL:));
        if (m1u) orig_dataTaskURL = (id (*)(id, SEL, NSURL *))method_setImplementation(m1u, (IMP)hook_dataTaskURL);
        Method m2 = class_getInstanceMethod(sessCls, @selector(dataTaskWithRequest:completionHandler:));
        if (m2) orig_dataTaskCH = (id (*)(id, SEL, NSURLRequest *, id))method_setImplementation(m2, (IMP)hook_dataTaskCH);
        Method m2u = class_getInstanceMethod(sessCls, @selector(dataTaskWithURL:completionHandler:));
        if (m2u) orig_dataTaskURLCH = (id (*)(id, SEL, NSURL *, id))method_setImplementation(m2u, (IMP)hook_dataTaskURLCH);
        Method m3 = class_getInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromData:));
        if (m3) orig_uploadData = (id (*)(id, SEL, NSURLRequest *, NSData *))method_setImplementation(m3, (IMP)hook_uploadData);
        Method m4 = class_getInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromData:completionHandler:));
        if (m4) orig_uploadDataCH = (id (*)(id, SEL, NSURLRequest *, NSData *, id))method_setImplementation(m4, (IMP)hook_uploadDataCH);
        Method m5 = class_getInstanceMethod(sessCls, @selector(downloadTaskWithRequest:));
        if (m5) orig_dlTask = (id (*)(id, SEL, NSURLRequest *))method_setImplementation(m5, (IMP)hook_dlTask);
        Method m6 = class_getInstanceMethod(sessCls, @selector(downloadTaskWithRequest:completionHandler:));
        if (m6) orig_dlTaskCH = (id (*)(id, SEL, NSURLRequest *, id))method_setImplementation(m6, (IMP)hook_dlTaskCH);
    }

    Class wkCls = objc_getClass("WKWebView");
    if (wkCls) {
        Method mw = class_getInstanceMethod(wkCls, @selector(loadRequest:));
        if (mw) orig_wk_load = (id (*)(id, SEL, NSURLRequest *))method_setImplementation(mw, (IMP)hook_wk_load);
    }
}
