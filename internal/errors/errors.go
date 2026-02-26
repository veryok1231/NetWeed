package errors

import "fmt"

type ErrorCode int

const (
	ErrInvalidCIDR ErrorCode = iota + 1
	ErrPermissionDenied
	ErrNetworkInterface
	ErrTimeout
	ErrTooManyOpenFiles
	ErrInvalidConfig
	ErrNoRoute
	ErrSocketCreate
)

type NetWeedError struct {
	Code    ErrorCode
	Message string
	Cause   error
}

func (e *NetWeedError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("[%d] %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("[%d] %s", e.Code, e.Message)
}

func (e *NetWeedError) Unwrap() error {
	return e.Cause
}

func New(code ErrorCode, message string, cause error) *NetWeedError {
	return &NetWeedError{
		Code:    code,
		Message: message,
		Cause:   cause,
	}
}

func InvalidCIDR(cidr string, cause error) *NetWeedError {
	return New(ErrInvalidCIDR, fmt.Sprintf("invalid CIDR format: %s", cidr), cause)
}

func PermissionDenied(cause error) *NetWeedError {
	return New(ErrPermissionDenied, "permission denied: root/administrator privileges required for raw socket operations", cause)
}

func NetworkInterface(cause error) *NetWeedError {
	return New(ErrNetworkInterface, "failed to find suitable network interface", cause)
}

func Timeout(operation string, cause error) *NetWeedError {
	return New(ErrTimeout, fmt.Sprintf("operation timed out: %s", operation), cause)
}

func TooManyOpenFiles(cause error) *NetWeedError {
	return New(ErrTooManyOpenFiles, "too many open files, consider reducing worker count or increasing ulimit", cause)
}

func InvalidConfig(message string, cause error) *NetWeedError {
	return New(ErrInvalidConfig, message, cause)
}

func NoRoute(ip string, cause error) *NetWeedError {
	return New(ErrNoRoute, fmt.Sprintf("no route to host: %s", ip), cause)
}

func SocketCreate(message string, cause error) *NetWeedError {
	return New(ErrSocketCreate, message, cause)
}

func IsPermissionDenied(err error) bool {
	if e, ok := err.(*NetWeedError); ok {
		return e.Code == ErrPermissionDenied
	}
	return false
}

func IsTimeout(err error) bool {
	if e, ok := err.(*NetWeedError); ok {
		return e.Code == ErrTimeout
	}
	return false
}
