package com.springauthstudy.member;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import java.util.List;
import java.util.Locale;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class MemberService {

    private final MemberRepository memberRepository;
    private final PasswordEncoder passwordEncoder;

    public MemberService(MemberRepository memberRepository, PasswordEncoder passwordEncoder) {
        this.memberRepository = memberRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public Member signup(String email, String rawPassword, String nickname) {
        // Foo@x.com 과 foo@x.com 이 다른 계정이 되지 않도록 소문자로 통일해서 저장한다.
        String normalizedEmail = email.toLowerCase(Locale.ROOT);

        // 1차 방어: 대부분의 중복은 여기서 걸러 DB 에러 없이 깔끔하게 응답한다.
        if (memberRepository.existsByEmail(normalizedEmail)) {
            throw new BusinessException(ErrorCode.DUPLICATE_EMAIL);
        }

        try {
            Member member = Member.create(normalizedEmail, passwordEncoder.encode(rawPassword), nickname);
            // save() 만 하면 INSERT 가 커밋 시점으로 미뤄져 이 try 밖에서 예외가 난다.
            // flush 로 INSERT 를 지금 실행해 UNIQUE 위반을 여기서 잡는다.
            return memberRepository.saveAndFlush(member);
        } catch (DataIntegrityViolationException e) {
            // 2차 방어: 동시에 같은 이메일로 가입해 위 검사를 둘 다 통과한 경우, DB UNIQUE 제약이 막는다.
            throw new BusinessException(ErrorCode.DUPLICATE_EMAIL);
        }
    }

    @Transactional(readOnly = true)
    public Member getMember(Long id) {
        // 토큰은 유효한데 회원이 사라진 경우(탈퇴 등). 토큰을 더는 믿을 수 없으니 인증 실패로 본다.
        return memberRepository.findById(id).orElseThrow(() -> new BusinessException(ErrorCode.UNAUTHORIZED));
    }

    /** 관리자용 회원 목록. 한 번에 너무 많이 읽지 않도록 크기를 100 으로 제한한다. */
    @Transactional(readOnly = true)
    public List<Member> getMembers(int page, int size) {
        return memberRepository.findAll(PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100))).getContent();
    }
}
