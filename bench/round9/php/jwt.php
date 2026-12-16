<?php

return [
    'algo' => env('JWT_ALGO', 'RS256'),  // expect: RSA
    'keys' => [
        'public' => env('JWT_PUBLIC_KEY', 'file://' . storage_path('jwt/public.pem')),
        'private' => env('JWT_PRIVATE_KEY', 'file://' . storage_path('jwt/private.pem')),
    ],
    'ttl' => 60,
    'legacy_hash' => 'sha1',  // expect: SHA1
    'blacklist_route' => '/auth/tokens/md5-legacy/revoke',
    'encrypt' => [
        'cipher' => 'AES-128-CBC',  // expect: AES128
    ],
];
