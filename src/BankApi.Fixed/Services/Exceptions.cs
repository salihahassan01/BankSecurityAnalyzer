namespace BankApi.Fixed.Services;

public sealed class NotFoundException(string message) : Exception(message);

public sealed class ForbiddenException(string message) : Exception(message);

public sealed class ConflictException(string message) : Exception(message);

public sealed class BusinessRuleException(string message) : Exception(message);

public sealed class AuthenticationFailedException() : Exception("Invalid email or password.");

public sealed class StatementGenerationException(string message, Exception? inner = null) : Exception(message, inner);
