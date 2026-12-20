package com.springauthstudy.global.exception;

/**
 * 업무 규칙 위반을 알리는 예외. 서비스 계층에서 던지고 GlobalExceptionHandler 가 응답으로 바꾼다.
 */
public class BusinessException extends RuntimeException {

    private final ErrorCode errorCode;

    public BusinessException(ErrorCode errorCode) {
        super(errorCode.getMessage());
        this.errorCode = errorCode;
    }

    public ErrorCode getErrorCode() {
        return errorCode;
    }
}
