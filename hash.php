<?php
// Temporary file to generate a bcrypt password hash for the owner account.
// Delete this file after you finish creating the owner account.
$hash = password_hash('Gymmanagement', PASSWORD_BCRYPT);
echo $hash;

