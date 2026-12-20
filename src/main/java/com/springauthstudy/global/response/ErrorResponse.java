package com.springauthstudy.global.response;

import com.springauthstudy.global.exception.ErrorCode;
import java.util.List;

/**
 * 모든 에러 응답의 공통 형식. 성공 응답은 감싸지 않고 DTO 를 그대로 반환한다.
 * 성공/실패는 HTTP 상태 코드가 이미 알려 주기 때문이다.
 *
 * @param code        ErrorCode 의 이름
 * @param message     사람이 읽는 설명
 * @param fieldErrors 입력 검증 실패 시 필드별 사유. 해당 없으면 빈 목록
 */
public record ErrorResponse(String code, String message, List<FieldError> fieldErrors) {

    public record FieldError(String field, String message) {
    }

    public static ErrorResponse of(ErrorCode errorCode) {
        return new ErrorResponse(errorCode.name(), errorCode.getMessage(), List.of());
    }

    public static ErrorResponse of(ErrorCode errorCode, List<FieldError> fieldErrors) {
        return new ErrorResponse(errorCode.name(), errorCode.getMessage(), fieldErrors);
    }
}
