const std = @import("std");

pub const version = std.SemanticVersion.parse(@import("package").version) catch @compileError("Invalid SDK package version");
