<?php

return [

    'tokens' => [
        'id_token_lifetime' => env('OAUTH_ID_TOKEN_LIFETIME', 3600), // 1 hour
    ],

    'clients' => [
        'max_redirect_uris' => 10,
    ],

];
