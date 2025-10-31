<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Laravel\Sanctum\HasApiTokens;
use App\Helpers\TripleCipherHelper;
use Spatie\Permission\Traits\HasRoles;

class User extends Authenticatable
{
    use HasApiTokens, Notifiable, HasRoles;

    protected $fillable = [
        'name',
        'email',
        'password',
    ];

    protected $hidden = [
        'password',
        'remember_token',
    ];

    // Mutator: password terenkripsi triple layer
    public function setPasswordAttribute($value)
    {
        $this->attributes['password'] = TripleCipherHelper::encrypt($value);
    }

    // Accessor: otomatis dekripsi password
    public function getPasswordAttribute($value)
    {
        return TripleCipherHelper::decrypt($value);
    }
}
