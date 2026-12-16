const std = @import("std");
const matrix = @import("matrix");

pub fn main(init: std.process.Init) !void {
    var buffer: [1024]u8 = undefined;
    var stdin = std.Io.File.stdin().readerStreaming(init.io, &buffer);
    const body = try stdin.interface.allocRemaining(init.gpa, .limited(65536));
    defer init.gpa.free(body);
    const doc = try matrix.parseJson(init.gpa, body);
    defer doc.deinit();
    const failure = try matrix.MatrixError.fromValue(401, doc.value);
    if (!std.mem.eql(u8, failure.errcode, "M_MISSING_TOKEN")) return error.UnexpectedMatrixError;
}
