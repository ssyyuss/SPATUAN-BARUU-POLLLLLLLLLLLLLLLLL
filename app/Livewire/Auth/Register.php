<?php

namespace App\Livewire\Auth;

use Livewire\Component;
use App\Models\User;
use App\Helpers\AesHelper;

class Register extends Component
{
    public $name, $email, $password, $password_confirmation;

    public function store()
    {
        $this->validate([
            'name' => 'required|string|max:255',
            'email' => 'required|email|unique:users,email',
            'password' => 'required|min:6|confirmed',
        ]);

        // Gunakan AES manual
        User::create([
            'name' => AesHelper::encrypt($this->name),
            'email' => AesHelper::encrypt($this->email),
            'password' => AesHelper::encrypt($this->password),
        ]);

        session()->flash('success', 'Registrasi berhasil menggunakan AES!');
        return redirect()->route('auth.login');
    }

    public function render()
    {
        return view('livewire.auth.register');
    }
}
