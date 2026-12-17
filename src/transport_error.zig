const HttpClient = @import("HttpClient.zig");

pub const TransportFailure = enum {
    connection_failed,
    tls_failed,
    invalid_response,
    truncated_response,
    unsupported_content_encoding,
    too_many_redirects,
    invalid_redirect,
    insecure_redirect,
    timeout,
    unsupported_host,
};

pub fn map(err: HttpClient.Error) TransportFailure {
    return switch (err) {
        error.ConnectionFailed => .connection_failed,
        error.TlsFailed => .tls_failed,
        error.InvalidResponse => .invalid_response,
        error.TruncatedResponse => .truncated_response,
        error.UnsupportedContentEncoding => .unsupported_content_encoding,
        error.TooManyRedirects => .too_many_redirects,
        error.InvalidRedirect => .invalid_redirect,
        error.InsecureRedirect => .insecure_redirect,
        error.Timeout => .timeout,
        error.InvalidUrl, error.UnsupportedScheme => .unsupported_host,
        error.InvalidHeader,
        error.UnsupportedOptions,
        error.InsecureCredentials,
        error.ResponseTooLarge,
        error.Canceled,
        error.ConcurrencyUnavailable,
        error.OutOfMemory,
        => unreachable,
    };
}
