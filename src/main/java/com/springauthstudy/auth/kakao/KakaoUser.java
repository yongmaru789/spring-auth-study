package com.springauthstudy.auth.kakao;

/** 카카오에서 확인한 사용자. nickname 은 동의하지 않으면 null 이다. */
public record KakaoUser(long id, String nickname) {
}
