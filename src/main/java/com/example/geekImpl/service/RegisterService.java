package com.example.geekImpl.service;


import com.example.geekImpl.entity.UserInfo;
import com.example.geekImpl.repository.UserInfoRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.Optional;

@Service
@RequiredArgsConstructor
public class RegisterService {

    private final UserInfoRepository userInfoRepository;
    private final PasswordEncoder encoder;


    public UserInfo save(UserInfo userInfo) {
        userInfo.setPassword(encoder.encode(userInfo.getPassword()));
        return  userInfoRepository.save(userInfo);
    }

    public UserInfo findUserByEmail(String name) {
        Optional<UserInfo> userInfo = userInfoRepository.findByEmail(name);
        return userInfo.orElse(null);
    }
}
